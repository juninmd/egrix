//! The dashboard: an event loop, a key map and nothing else. State and actions
//! are in `app`, drawing is in `ui`, colors are in `theme`.

mod app;
mod theme;
mod ui;

use crate::model::Report;
use crate::scan::{self, Env, Options};
use anyhow::Result;
use app::{App, Modal, Tab};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::DefaultTerminal;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

pub fn run() -> Result<ExitCode> {
    let env = Env::load()?;
    let mut terminal = ratatui::init();
    let outcome = (|| -> Result<ExitCode> {
        let Some(mut app) = boot(&mut terminal, env)? else {
            return Ok(ExitCode::SUCCESS);
        };
        while !app.quit {
            terminal.draw(|frame| ui::draw(frame, &app))?;
            if app.checking.is_some() {
                app.run_check();
                continue;
            }
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    if let Err(error) = on_key(&mut app, key) {
                        app.info("Could not do that", vec![format!("{error:#}")]);
                    }
                }
            }
        }
        Ok(ExitCode::from(u8::from(app.report.has_new_findings())))
    })();
    ratatui::restore();
    outcome
}

/// The first frame: the scan reads the whole history and that can take minutes,
/// so it runs on another thread while the terminal shows how far it got. Quitting
/// here leaves the scan behind and exits.
fn boot(terminal: &mut DefaultTerminal, env: Env) -> Result<Option<App>> {
    let done = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(0));
    let (sender, receiver) = mpsc::channel::<(Env, Report)>();
    let (files_done, files_total) = (Arc::clone(&done), Arc::clone(&total));
    std::thread::spawn(move || {
        let report = scan::scan_with(&env, &Options::default(), &mut |done, all| {
            files_done.store(done, Ordering::Relaxed);
            files_total.store(all, Ordering::Relaxed);
        });
        // The environment comes back with the report: the dashboard needs it.
        let _ = sender.send((env, report));
    });
    loop {
        terminal.draw(|frame| ui::draw_boot(frame, done.load(Ordering::Relaxed), total.load(Ordering::Relaxed)))?;
        match receiver.try_recv() {
            Ok((env, report)) => return Ok(Some(App::new(env, report))),
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => anyhow::bail!("the scan stopped before it finished"),
        }
        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press && (ctrl_c(&key) || matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)) {
                    return Ok(None);
                }
            }
        }
    }
}

fn ctrl_c(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c')
}

fn on_key(app: &mut App, key: KeyEvent) -> Result<()> {
    if ctrl_c(&key) {
        app.quit = true;
        return Ok(());
    }
    if app.modal.is_some() {
        return on_modal_key(app, key.code);
    }
    if app.typing {
        on_filter_key(app, key.code);
        return Ok(());
    }
    if app.view.is_some() {
        on_view_key(app, key.code);
        return Ok(());
    }
    match key.code {
        KeyCode::Char('q') => app.quit = true,
        KeyCode::Char('1') => app.go(Tab::Summary),
        KeyCode::Char('2') => app.go(Tab::Secrets),
        KeyCode::Char('3') => app.go(Tab::Egress),
        KeyCode::Tab => app.next_tab(),
        KeyCode::Down | KeyCode::Char('j') => app.move_by(1),
        KeyCode::Up | KeyCode::Char('k') => app.move_by(-1),
        KeyCode::PageDown => app.move_by(10),
        KeyCode::PageUp => app.move_by(-10),
        KeyCode::Home => app.move_to_first(),
        KeyCode::End => app.move_to_last(),
        KeyCode::Enter => app.open(),
        KeyCode::Char('?') => app.help(),
        KeyCode::Char('s') => app.cycle_period(),
        KeyCode::Char('b') => app.accept_baseline()?,
        KeyCode::Char('/') if app.tab != Tab::Summary => app.typing = true,
        KeyCode::Esc if app.is_filtered() => app.clear_filters(),
        code => return on_tab_key(app, code),
    }
    Ok(())
}

fn on_tab_key(app: &mut App, code: KeyCode) -> Result<()> {
    match (app.tab, code) {
        (Tab::Summary, KeyCode::Char('u')) => app.show_remote = !app.show_remote,
        (Tab::Secrets, KeyCode::Char('g')) => app.cycle_group(),
        (Tab::Secrets, KeyCode::Char('t')) => app.toggle_rotated()?,
        (Tab::Secrets, KeyCode::Char('o')) => app.open_rotation(),
        (Tab::Secrets, KeyCode::Char('i')) => app.toggle_ignored()?,
        (Tab::Secrets, KeyCode::Char('m')) => app.ask_mask_selected(),
        (Tab::Secrets, KeyCode::Char('M')) => app.ask_mask_all(),
        (Tab::Secrets, KeyCode::Char('u')) => app.unmask_selected()?,
        (Tab::Secrets, KeyCode::Char('U')) => app.ask_unmask_all(),
        (Tab::Secrets, KeyCode::Char('r')) => app.toggle_reveal(),
        (Tab::Secrets, KeyCode::Char('v')) => app.ask_verify(),
        (Tab::Egress, KeyCode::Char('a')) => app.set_host(true)?,
        (Tab::Egress, KeyCode::Char('d')) => app.set_host(false)?,
        _ => {}
    }
    Ok(())
}

fn on_modal_key(app: &mut App, code: KeyCode) -> Result<()> {
    match (app.modal.take(), code) {
        (Some(Modal::Confirm { action, .. }), KeyCode::Enter | KeyCode::Char('y')) => app.apply(action),
        (Some(modal @ Modal::Confirm { .. }), code) if !matches!(code, KeyCode::Esc | KeyCode::Char('n' | 'q')) => {
            app.modal = Some(modal);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn on_filter_key(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Enter => app.typing = false,
        KeyCode::Esc => {
            app.typing = false;
            app.set_filter(String::new());
        }
        KeyCode::Backspace => {
            let mut f = app.filter.clone();
            f.pop();
            app.set_filter(f);
        }
        KeyCode::Char(c) => app.set_filter(format!("{}{c}", app.filter)),
        _ => {}
    }
}

fn on_view_key(app: &mut App, code: KeyCode) {
    let Some(view) = app.view.as_mut() else { return };
    match code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => app.view = None,
        KeyCode::Tab | KeyCode::Char('r') => view.toggle_raw(),
        KeyCode::Down | KeyCode::Char('j') => view.scroll_by(1),
        KeyCode::Up | KeyCode::Char('k') => view.scroll_by(-1),
        KeyCode::PageDown | KeyCode::Char(' ') => view.scroll_by(10),
        KeyCode::PageUp => view.scroll_by(-10),
        KeyCode::Home => view.scroll.set(Some(0)),
        KeyCode::End => view.scroll.set(Some(usize::MAX)),
        KeyCode::Char('n') | KeyCode::Right => view.turn(1),
        KeyCode::Char('p') | KeyCode::Left => view.turn(-1),
        _ => {}
    }
}
