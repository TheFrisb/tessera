//! The terminal UI of `tessera run`.
//!
//! One loop on the thread everything else runs on. It waits for a key, for a change the agent
//! made to the [state](state::State), for the spinner's tick, or for a signal, and then draws.
//! What the user asks for goes to the agent as [`Command`]s over a channel; what the agent
//! does comes back as events through the [`UiSink`].

mod command;
mod sink;
mod state;
mod view;

use std::{path::PathBuf, time::Duration};

use anyhow::Context as _;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures::StreamExt as _;
use ratatui::{DefaultTerminal, widgets::Block};
use ratatui_textarea::TextArea;
use tessera_agent::{Command, addresses_of};
use tessera_cap::{Resource, Rights, parse_host};
use tokio::{
    sync::mpsc,
    task::spawn_blocking,
    time::{MissedTickBehavior, interval},
};

use self::{
    command::{HELP, Line},
    view::View,
};
pub(crate) use self::{
    sink::UiSink,
    state::{Busy, State, Status},
};
use crate::stop::Stop;

/// How often the spinner turns.
const TICK: Duration = Duration::from_millis(100);

/// How many lines the page keys move the transcript.
const PAGE: usize = 10;

/// Whether the UI goes on after a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Continue,
    Quit,
}

/// What the loop keeps between two keys.
struct App<'a> {
    sink: &'a UiSink,
    commands: mpsc::Sender<Command>,
    /// Relative paths in `/grant` start here, as the tools' paths do.
    workspace: PathBuf,
    input: TextArea<'static>,
    view: View,
}

/// An empty input line.
fn new_input() -> TextArea<'static> {
    let mut input = TextArea::default();
    input.set_block(Block::bordered().title(" Input "));
    input.set_placeholder_text("A task for the agent, or /help");
    // One line: there is no other line to tell the cursor's apart from.
    input.set_cursor_line_style(ratatui::style::Style::new());
    input
}

/// Runs the UI until the user quits or the terminal goes away.
///
/// # Errors
///
/// Fails if the terminal cannot be read or drawn on.
pub(crate) async fn run(
    terminal: &mut DefaultTerminal,
    sink: &UiSink,
    commands: mpsc::Sender<Command>,
    workspace: PathBuf,
) -> anyhow::Result<()> {
    let mut app = App {
        sink,
        commands,
        workspace,
        input: new_input(),
        view: View::default(),
    };
    let mut keys = EventStream::new();
    let mut ticks = interval(TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // Ending the loop, and not dying on the signal, lets the enforcer remove its cgroups on
    // the way out. A closed terminal window arrives as a hangup.
    let mut stop = Stop::new()?;

    loop {
        let busy = {
            let state = sink.state();
            terminal
                .draw(|frame| view::draw(frame, &state, &app.input, &mut app.view))
                .context("the screen could not be drawn")?;
            state.busy != Busy::Idle
        };
        tokio::select! {
            event = keys.next() => match event {
                Some(Ok(Event::Key(key))) => {
                    if app.key(key).await == Flow::Quit {
                        return Ok(());
                    }
                }
                Some(Ok(Event::Paste(text))) => app.paste(&text),
                // A new window size, the mouse: drawing again is all there is to do.
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(error).context("the terminal could not be read"),
                None => return Ok(()),
            },
            () = sink.changed() => {}
            _ = ticks.tick(), if busy => app.view.tick = app.view.tick.wrapping_add(1),
            () = stop.asked() => return Ok(()),
        }
    }
}

impl App<'_> {
    /// Acts on one key.
    async fn key(&mut self, key: KeyEvent) -> Flow {
        if key.kind == KeyEventKind::Release {
            return Flow::Continue;
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            // In a full-screen UI the terminal passes Ctrl-C on as a key, not as a signal.
            KeyCode::Char('c' | 'd') if control => return Flow::Quit,
            KeyCode::Enter => return self.submit().await,
            // Stops the work on the task: a model that goes round in circles, a tool that
            // hangs. With nothing in work the key does nothing.
            KeyCode::Esc => {
                if self.sink.state().busy != Busy::Idle {
                    return self.send(Command::Cancel).await;
                }
            }
            // The input widget would start a second line on these.
            KeyCode::Char('m' | 'j') if control => {}
            KeyCode::PageUp => self.view.scroll = self.view.scroll.saturating_add(PAGE),
            KeyCode::PageDown => self.view.scroll = self.view.scroll.saturating_sub(PAGE),
            _ => {
                self.input.input(key);
            }
        }
        Flow::Continue
    }

    /// Puts pasted text into the input line, as one line.
    ///
    /// Pasted text is not typed text: a line break in it must not send anything. Without
    /// this, a pasted note that happens to hold a line starting with `/grant` would be carried
    /// out. The user reads the line and presses Enter.
    fn paste(&mut self, text: &str) {
        let line: String = text
            .chars()
            .map(|character| {
                if character.is_control() {
                    ' '
                } else {
                    character
                }
            })
            .collect();
        self.input.insert_str(line);
    }

    /// Acts on the line in the input, and empties it.
    async fn submit(&mut self) -> Flow {
        let typed = std::mem::replace(&mut self.input, new_input());
        let line = typed.lines().join(" ");
        // Whatever was asked, its answer appears at the end.
        self.view.scroll = 0;
        match command::parse(&line) {
            Ok(Line::Empty) => Flow::Continue,
            Ok(Line::Quit) => Flow::Quit,
            Ok(Line::Help) => {
                let mut state = self.sink.state();
                for line in HELP {
                    state.note(line);
                }
                Flow::Continue
            }
            Ok(Line::Prompt(prompt)) => {
                if self.sink.state().busy == Busy::Idle {
                    self.send(Command::Prompt(prompt)).await
                } else {
                    self.note("The agent is still working. /grant and /revoke work meanwhile.");
                    Flow::Continue
                }
            }
            Ok(Line::Revoke(id)) => self.send(Command::Revoke(id)).await,
            Ok(Line::RevokeAndStop(id)) => self.send(Command::RevokeAndStop(id)).await,
            Ok(Line::Grant {
                target,
                rights,
                lifetime,
            }) => self.grant(target, rights, lifetime).await,
            Ok(Line::Allow) => {
                // Taken, not read: what was offered is granted once.
                let offer = self.sink.state().offer.take();
                match offer.map(|offer| (offer.rights.parse::<Rights>(), offer.target)) {
                    Some((Ok(rights), target)) => {
                        self.note(format!("/grant {target} {rights}"));
                        self.grant(target, rights, None).await
                    }
                    Some((Err(_), _)) | None => {
                        self.note("The kernel has refused nothing that /allow could grant.");
                        Flow::Continue
                    }
                }
            }
            Err(reason) => {
                self.note(reason);
                Flow::Continue
            }
        }
    }

    /// Carries out a `/grant`.
    async fn grant(&self, target: String, rights: Rights, lifetime: Option<Duration>) -> Flow {
        match self.resources(target, rights).await {
            Ok(resources) => {
                for resource in resources {
                    let grant = match lifetime {
                        None => Command::Grant { resource, rights },
                        Some(lifetime) => Command::GrantFor {
                            resource,
                            rights,
                            lifetime,
                        },
                    };
                    if self.send(grant).await == Flow::Quit {
                        return Flow::Quit;
                    }
                }
                Flow::Continue
            }
            Err(reason) => {
                self.note(format!("not done: {reason}"));
                Flow::Continue
            }
        }
    }

    /// What a `/grant` names: one file or folder, or every address of a host.
    async fn resources(&self, target: String, rights: Rights) -> Result<Vec<Resource>, String> {
        if command::is_for_a_host(rights)? {
            // Looking a name up can take seconds. Off this thread, the agent and its tools
            // are not held up; only this line of input waits.
            let looked_up = spawn_blocking(move || parse_host(&target, &mut addresses_of));
            looked_up.await.map_err(|error| error.to_string())?
        } else {
            command::file(&self.workspace, &target).map(|file| vec![file])
        }
    }

    fn note(&self, text: impl Into<String>) {
        self.sink.state().note(text);
    }

    /// Hands a command to the agent. If the agent is gone, so is the reason to stay.
    async fn send(&self, command: Command) -> Flow {
        match self.commands.send(command).await {
            Ok(()) => Flow::Continue,
            Err(_) => Flow::Quit,
        }
    }
}

#[cfg(test)]
mod tests {
    use tessera_agent::Event as RunEvent;
    use tessera_cap::CapabilityId;

    use super::{state::Entry, *};

    struct Fixture {
        sink: UiSink,
        commands: mpsc::Sender<Command>,
        received: mpsc::Receiver<Command>,
    }

    fn fixture() -> Fixture {
        let state = State::new(Status {
            label: "none",
            mode: None,
            model: "replay".to_owned(),
            max_turns: 20,
        });
        let (commands, received) = mpsc::channel(8);
        Fixture {
            sink: UiSink::new(state),
            commands,
            received,
        }
    }

    impl Fixture {
        fn app(&self) -> App<'_> {
            App {
                sink: &self.sink,
                commands: self.commands.clone(),
                workspace: PathBuf::from("/usr"),
                input: new_input(),
                view: View::default(),
            }
        }

        fn notes(&self) -> Vec<String> {
            let state = self.sink.state();
            let notes = state.entries.iter().filter_map(|entry| match entry {
                Entry::Note(text) => Some(text.clone()),
                _ => None,
            });
            notes.collect()
        }
    }

    /// Types `text` and presses Enter.
    async fn enter(app: &mut App<'_>, text: &str) -> Flow {
        for character in text.chars() {
            let key = KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE);
            assert_eq!(app.key(key).await, Flow::Continue);
        }
        app.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
            .await
    }

    #[tokio::test]
    async fn pasted_text_is_one_line_and_is_not_sent() {
        let mut fixture = fixture();
        let mut app = fixture.app();

        app.paste("Summarise this:\n/grant ../secret.txt r\r\nThanks.");

        assert_eq!(
            app.input.lines(),
            ["Summarise this: /grant ../secret.txt r  Thanks."]
        );
        drop(app);
        assert!(fixture.received.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_typed_task_goes_to_the_agent_and_the_line_is_emptied() {
        let mut fixture = fixture();
        let mut app = fixture.app();

        assert_eq!(
            enter(&mut app, "Summarise notes.txt.").await,
            Flow::Continue
        );

        assert!(app.input.is_empty());
        drop(app);
        let sent = fixture.received.try_recv();
        assert_eq!(sent, Ok(Command::Prompt("Summarise notes.txt.".to_owned())));
    }

    #[tokio::test]
    async fn a_task_typed_while_the_agent_works_is_not_sent() {
        let mut fixture = fixture();
        fixture.sink.state().apply(&RunEvent::Prompt {
            text: "First.".to_owned(),
        });
        let mut app = fixture.app();

        enter(&mut app, "Second.").await;
        // A change to the session is sent all the same: that is the point of it.
        enter(&mut app, "/revoke 1").await;

        drop(app);
        let sent = fixture.received.try_recv();
        assert_eq!(sent, Ok(Command::Revoke(CapabilityId::from_raw(1))));
        assert!(fixture.notes()[0].starts_with("The agent is still working."));
    }

    #[tokio::test]
    async fn a_grant_names_the_real_path_relative_to_the_workspace() {
        let mut fixture = fixture();
        let mut app = fixture.app();

        enter(&mut app, "/grant bin/** rx").await;
        enter(&mut app, "/grant 127.0.0.1:8080 c").await;
        enter(&mut app, "/grant /etc/hostname rc").await;

        drop(app);
        let mut sent = Vec::new();
        while let Ok(Command::Grant { resource, rights }) = fixture.received.try_recv() {
            sent.push(format!("{resource} {rights}"));
        }
        assert_eq!(sent, ["/usr/bin/** rx", "127.0.0.1:8080 c"]);
        assert!(fixture.notes()[0].starts_with("not done: c is for hosts"));
    }

    #[tokio::test]
    async fn allow_grants_what_the_kernel_last_refused_and_only_once() {
        let mut fixture = fixture();
        let mut app = fixture.app();

        // Nothing was refused yet.
        enter(&mut app, "/allow").await;
        fixture
            .sink
            .state()
            .apply(&state::tests::refusal(1, "/usr/bin/env"));
        enter(&mut app, "/allow").await;
        enter(&mut app, "/allow").await;

        drop(app);
        let mut sent = Vec::new();
        while let Ok(Command::Grant { resource, rights }) = fixture.received.try_recv() {
            sent.push(format!("{resource} {rights}"));
        }
        assert_eq!(sent, ["/usr/bin/env r"]);
        let notes = fixture.notes();
        assert!(
            notes[0].starts_with("The kernel has refused nothing"),
            "{notes:?}"
        );
        assert_eq!(notes[1], "/grant /usr/bin/env r");
        assert!(
            notes[2].starts_with("The kernel has refused nothing"),
            "{notes:?}"
        );
    }

    #[tokio::test]
    async fn escape_cancels_the_work_and_does_nothing_without_any() {
        let mut fixture = fixture();
        let mut app = fixture.app();
        let escape = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);

        assert_eq!(app.key(escape).await, Flow::Continue);
        fixture.sink.state().apply(&RunEvent::Prompt {
            text: "First.".to_owned(),
        });
        assert_eq!(app.key(escape).await, Flow::Continue);

        drop(app);
        assert_eq!(fixture.received.try_recv(), Ok(Command::Cancel));
        assert!(fixture.received.try_recv().is_err());
    }

    #[tokio::test]
    async fn help_and_mistakes_are_answered_in_the_transcript() {
        let mut fixture = fixture();
        let mut app = fixture.app();

        enter(&mut app, "/help").await;
        enter(&mut app, "/mode audit").await;

        drop(app);
        let notes = fixture.notes();
        assert_eq!(notes.len(), HELP.len() + 1);
        assert_eq!(notes[HELP.len()], "/mode is not a command: try /help");
        assert!(fixture.received.try_recv().is_err());
    }

    #[tokio::test]
    async fn quitting_is_a_command_or_a_key() {
        let fixture = fixture();
        let mut app = fixture.app();

        assert_eq!(enter(&mut app, "/quit").await, Flow::Quit);
        let key = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(app.key(key).await, Flow::Quit);
    }
}
