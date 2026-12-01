//! The dashboard: an event loop, a key map and nothing else. State and actions
//! are in `app`, drawing is in `ui`.

mod app;
mod ui;

use crate::scan::Env;
use anyhow::Result;
use app::{App, Modal, Tab};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::process::ExitCode;

pub fn run() -> Result<ExitCode> {
    let env = Env::load()?;
    let mut app = App::new(env);
    let mut terminal = ratatui::init();
    let outcome = (|| -> Result<()> {
        while !app.quit {
            terminal.draw(|frame| ui::draw(frame, &app))?;
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    if let Err(error) = on_key(&mut app, key) {
                        app.info("Could not do that", vec![format!("{error:#}")]);
                    }
                }
            }
        }
        Ok(())
    })();
    ratatui::restore();
    outcome?;
    Ok(ExitCode::from(u8::from(app.report.has_new_findings())))
}

fn on_key(app: &mut App, key: KeyEvent) -> Result<()> {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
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
        KeyCode::Enter => app.open(),
        KeyCode::Char('?') => app.help(),
        KeyCode::Char('s') => app.cycle_period(),
        KeyCode::Char('b') => app.accept_baseline()?,
        KeyCode::Char('/') if app.tab != Tab::Summary => app.typing = true,
        KeyCode::Esc if !app.filter.is_empty() => app.set_filter(String::new()),
        code => return on_tab_key(app, code),
    }
    Ok(())
}

fn on_tab_key(app: &mut App, code: KeyCode) -> Result<()> {
    match (app.tab, code) {
        (Tab::Summary, KeyCode::Char('u')) => app.show_remote = !app.show_remote,
        (Tab::Secrets, KeyCode::Char('g')) => app.cycle_group(),
        (Tab::Secrets, KeyCode::Char('t')) => app.toggle_rotated()?,
        (Tab::Secrets, KeyCode::Char('i')) => app.toggle_ignored()?,
        (Tab::Secrets, KeyCode::Char('m')) => app.ask_mask_selected(),
        (Tab::Secrets, KeyCode::Char('M')) => app.ask_mask_all(),
        (Tab::Secrets, KeyCode::Char('u')) => app.unmask_selected()?,
        (Tab::Secrets, KeyCode::Char('U')) => app.ask_unmask_all(),
        (Tab::Secrets, KeyCode::Char('r')) => app.toggle_reveal(),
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
    let pages = view.pages.len().max(1);
    match code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => app.view = None,
        KeyCode::Char('n') | KeyCode::Right => view.page = (view.page + 1) % pages,
        KeyCode::Char('p') | KeyCode::Left => view.page = (view.page + pages - 1) % pages,
        _ => {}
    }
}
