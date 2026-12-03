//! Drawing: the state in, a frame out.
//!
//! ```text
//! ┌ Transcript ───────────────┐┌ Capabilities ──┐
//! │                           ││                │
//! │                           │├ Kernel events ─┤
//! ├ Input ────────────────────┤│                │
//! └───────────────────────────┘└────────────────┘
//!  both · enforce · model · turn 3/20
//! ```

use std::fmt::Write as _;

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Paragraph},
};
use ratatui_textarea::TextArea;
use tessera_agent::{CapabilityRecord, KernelRecord, RefusedBy};

use super::state::{Busy, Entry, Outcome, State};
use crate::lines::plain;

/// What the screen shows that is neither the run's nor the input line's.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct View {
    /// How many lines the transcript is scrolled up from its end.
    pub(crate) scroll: usize,
    /// Counts up while the agent is busy, to turn the spinner.
    pub(crate) tick: usize,
}

/// The spinner's frames.
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// The width of the column the transcript's labels stand in.
const LABEL: usize = 7;

const DIM: Style = Style::new().fg(Color::DarkGray);
const BAD: Style = Style::new().fg(Color::Red);
const BOLD: Style = Style::new().add_modifier(Modifier::BOLD);
const WORKING: Style = Style::new().fg(Color::Yellow);

/// Draws the whole screen. Clamps `view.scroll` to what there is to scroll.
pub(crate) fn draw(frame: &mut Frame<'_>, state: &State, input: &TextArea<'_>, view: &mut View) {
    let area = frame.area();
    if area.width < 40 || area.height < 10 {
        frame.render_widget(Paragraph::new("The terminal is too small."), area);
        return;
    }
    let [panes, status] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(area);
    let [left, right] =
        Layout::horizontal([Constraint::Percentage(62), Constraint::Percentage(38)]).areas(panes);
    let [transcript, prompt] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).areas(left);

    let held = capabilities(state, inner(right.width));
    let wanted = u16::try_from(held.len() + 2).unwrap_or(u16::MAX);
    let height = wanted.clamp(3, (right.height / 2).max(3));
    let [capabilities, kernel] =
        Layout::vertical([Constraint::Length(height), Constraint::Min(0)]).areas(right);

    draw_transcript(frame, state, view, transcript);
    frame.render_widget(input, prompt);
    let pane = Paragraph::new(held).block(Block::bordered().title(" Capabilities "));
    frame.render_widget(pane, capabilities);
    draw_kernel(frame, state, kernel);
    frame.render_widget(Paragraph::new(status_line(state, view.tick)), status);
}

/// The width or height left inside a border.
fn inner(outer: u16) -> usize {
    usize::from(outer.saturating_sub(2))
}

fn draw_transcript(frame: &mut Frame<'_>, state: &State, view: &mut View, area: Rect) {
    let lines = transcript(state, inner(area.width));
    let height = inner(area.height);
    view.scroll = view.scroll.min(lines.len().saturating_sub(height));
    let first = lines.len().saturating_sub(height + view.scroll);
    let shown: Vec<Line<'_>> = lines.into_iter().skip(first).take(height).collect();
    let title = if view.scroll == 0 {
        " Transcript "
    } else {
        " Transcript (scrolled: PageDown for the end) "
    };
    let pane = Paragraph::new(shown).block(Block::bordered().title(title));
    frame.render_widget(pane, area);
}

fn draw_kernel(frame: &mut Frame<'_>, state: &State, area: Rect) {
    let (width, height) = (inner(area.width), inner(area.height));
    let mut lines: Vec<Line<'_>> = Vec::new();
    // Each record takes at least one line, so no more than `height` of them can be seen.
    let skipped = state.kernel.len().saturating_sub(height);
    for record in state.kernel.iter().skip(skipped) {
        lines.extend(kernel_lines(record, width));
    }
    if let Some(offer) = &state.offer {
        let text = format!("/allow grants {} on {}", offer.rights, offer.target);
        let wrapped = wrap(&text, width).into_iter();
        lines.extend(wrapped.map(|line| Line::styled(line, BOLD)));
    }
    if lines.is_empty() {
        let text = if state.status.mode.is_some() {
            "Nothing reported yet."
        } else {
            "The kernel side is off."
        };
        lines.push(Line::styled(text, DIM));
    }
    let first = lines.len().saturating_sub(height);
    let shown: Vec<Line<'_>> = lines.into_iter().skip(first).collect();
    let pane = Paragraph::new(shown).block(Block::bordered().title(" Kernel events "));
    frame.render_widget(pane, area);
}

/// The transcript as lines no wider than `width`.
fn transcript(state: &State, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for entry in &state.entries {
        match entry {
            Entry::You(text) => {
                if !lines.is_empty() {
                    lines.push(Line::default());
                }
                labelled(&mut lines, "you", Color::Cyan, text, width);
            }
            Entry::Agent(text) => labelled(&mut lines, "agent", Color::Green, text, width),
            Entry::Call {
                tool,
                summary,
                outcome,
                ..
            } => {
                let room = width.saturating_sub(width_of(tool) + 4);
                lines.push(Line::from(vec![
                    Span::styled("▶ ", Style::new().fg(Color::Yellow)),
                    Span::styled(tool.clone(), BOLD),
                    Span::raw(format!("  {}", cut(&first_line(summary), room))),
                ]));
                if let Some(outcome) = outcome {
                    result(&mut lines, outcome, width);
                }
            }
            Entry::Refused { tool, by, reason } => {
                let by = match by {
                    RefusedBy::Harness => "harness",
                    RefusedBy::Guard => "guard",
                };
                let text = format!("{tool}  refused by the {by}: {reason}");
                hanging(&mut lines, "✗ ", &text, BAD, width);
            }
            Entry::Note(text) => hanging(&mut lines, "· ", text, DIM, width),
        }
    }
    lines
}

/// `you    text`, the text wrapped and its further lines indented under itself.
fn labelled(lines: &mut Vec<Line<'static>>, label: &str, colour: Color, text: &str, width: usize) {
    let style = BOLD.fg(colour);
    for (index, line) in wrap(text, width.saturating_sub(LABEL))
        .into_iter()
        .enumerate()
    {
        let label = if index == 0 { label } else { "" };
        lines.push(Line::from(vec![
            Span::styled(format!("{label:<LABEL$}"), style),
            Span::raw(line),
        ]));
    }
}

/// `mark` and the text, wrapped, further lines indented by the mark's width.
fn hanging(lines: &mut Vec<Line<'static>>, mark: &str, text: &str, style: Style, width: usize) {
    let indent = width_of(mark);
    for (index, line) in wrap(text, width.saturating_sub(indent))
        .into_iter()
        .enumerate()
    {
        let mark = if index == 0 { mark } else { "" };
        lines.push(Line::styled(format!("{mark:<indent$}{line}"), style));
    }
}

/// How a tool call ended: `exit code 0 · 2.1 s`, then the start of what it printed.
fn result(lines: &mut Vec<Line<'static>>, outcome: &Outcome, width: usize) {
    let style = if outcome.failed { BAD } else { DIM };
    let took = duration(outcome.duration_ms);
    lines.push(Line::styled(
        format!(
            "  {} · {took}",
            cut(&outcome.headline, width.saturating_sub(took.len() + 5))
        ),
        style,
    ));
    let room = width.saturating_sub(4);
    for line in &outcome.lines {
        lines.push(Line::styled(
            format!("    {}", cut(&plain(line), room)),
            DIM,
        ));
    }
    if outcome.more > 0 {
        let noun = if outcome.more == 1 { "line" } else { "lines" };
        lines.push(Line::styled(
            format!("    ... {} more {noun}", outcome.more),
            DIM,
        ));
    }
}

/// The capabilities pane: the session's, then those of the tool call in progress.
fn capabilities(state: &State, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::styled("Session", DIM)];
    if state.session.is_empty() {
        lines.push(Line::styled(" (none)", DIM));
    }
    lines.extend(state.session.iter().map(|held| capability(held, width)));
    if let Some(first) = state.call.first() {
        // `call 3` becomes `Call 3`.
        let holder = first.holder.replacen('c', "C", 1);
        lines.push(Line::styled(holder, DIM));
        lines.extend(state.call.iter().map(|held| capability(held, width)));
    }
    lines
}

/// ` #3 /work/**            rw`. A resource that does not fit loses its start, not its end: the
/// end of a path says more.
fn capability(held: &CapabilityRecord, width: usize) -> Line<'static> {
    let id = format!(" #{:<3}", held.id);
    let room = width.saturating_sub(id.len() + held.rights.len() + 1);
    let resource = cut_start(&held.resource, room);
    Line::from(vec![
        Span::styled(id, DIM),
        Span::raw(format!("{resource:<room$} ")),
        Span::styled(held.rights.clone(), BOLD),
    ])
}

/// `DENY call 3: open /etc/shadow (r) by cat`, wrapped, coloured by the verdict.
fn kernel_lines(record: &KernelRecord, width: usize) -> Vec<Line<'static>> {
    let (word, style) = match record.verdict {
        "deny" => ("DENY", BAD),
        "would_deny" => ("WOULD DENY", Style::new().fg(Color::Yellow)),
        "allow" => ("ALLOW", Style::new().fg(Color::Green)),
        other => (other, DIM),
    };
    let call = record
        .call
        .map_or_else(|| "?".to_owned(), |call| call.to_string());
    let text = format!(
        "{word} call {call}: {} by {}",
        record.attempt(),
        record.comm
    );
    // Further lines of the same record stand back, so that records can be told apart.
    let wrapped = wrap(&text, width.saturating_sub(2)).into_iter().enumerate();
    let lines = wrapped.map(|(index, line)| {
        let indent = if index == 0 { "" } else { "  " };
        Line::styled(format!("{indent}{line}"), style)
    });
    lines.collect()
}

/// ` ⠋ call 3 is running · both · enforce · qwen3.5-9b · turn 3/20`. What changes comes first:
/// a narrow terminal cuts the end.
fn status_line(state: &State, tick: usize) -> Line<'static> {
    let status = &state.status;
    let mut fixed = format!(" · {}", status.label);
    for part in [status.mode, Some(status.model.as_str())]
        .into_iter()
        .flatten()
    {
        fixed.push_str(" · ");
        fixed.push_str(part);
    }
    if state.turn > 0 {
        // Writing to a `String` cannot fail.
        write!(fixed, " · turn {}/{}", state.turn, status.max_turns).ok();
    }
    let spinner = SPINNER[tick % SPINNER.len()];
    let doing = match state.busy {
        Busy::Idle => Span::raw(" ready"),
        Busy::Model => Span::styled(format!(" {spinner} the model is thinking"), WORKING),
        Busy::Tool(call) => Span::styled(format!(" {spinner} call {call} is running"), WORKING),
    };
    Line::from(vec![doing, Span::styled(fixed, DIM)])
}

/// `350 ms`, `2.1 s`.
fn duration(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{}.{} s", ms / 1000, ms % 1000 / 100)
    }
}

/// How many columns `text` takes on the screen, by the library's own count.
fn width_of(text: &str) -> usize {
    Line::raw(text).width()
}

/// The first line of `text`, made [`plain`].
fn first_line(text: &str) -> String {
    plain(text.lines().next().unwrap_or_default())
}

/// The longest start of `text` that is at most `width` columns wide, and the rest.
fn split(text: &str, width: usize) -> (&str, &str) {
    let mut used = 0;
    let mut buffer = [0; 4];
    for (index, character) in text.char_indices() {
        used += width_of(character.encode_utf8(&mut buffer));
        // A first character wider than the line is taken anyway, or nothing would ever fit.
        if used > width && index > 0 {
            return text.split_at(index);
        }
    }
    (text, "")
}

/// `text` if it fits in `width` columns, or its start and `...`.
fn cut(text: &str, width: usize) -> String {
    if width_of(text) <= width {
        return text.to_owned();
    }
    let (start, _) = split(text, width.saturating_sub(3));
    format!("{start}...")
}

/// `text` if it fits in `width` columns, or `...` and its end.
fn cut_start(text: &str, width: usize) -> String {
    if width_of(text) <= width {
        return text.to_owned();
    }
    let mut rest = text;
    while width_of(rest) + 3 > width && !rest.is_empty() {
        let mut characters = rest.chars();
        characters.next();
        rest = characters.as_str();
    }
    format!("...{rest}")
}

/// Breaks `text` into lines of at most `width` columns, at spaces where it can.
///
/// The text's own line breaks are kept, and so is the indentation of each line, which is what
/// makes code in a model's answer readable. A word longer than a line is cut. Written by hand
/// because the library's way of counting the lines of a wrapped paragraph is not stable yet,
/// and the transcript needs the count to scroll.
pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    for paragraph in text.lines() {
        let paragraph = plain(paragraph);
        let indent: String = paragraph
            .chars()
            .take_while(|character| *character == ' ')
            .take(width / 2)
            .collect();
        let mut line = indent.clone();
        for mut word in paragraph.split_whitespace() {
            let empty = line.len() == indent.len();
            if !empty && width_of(&line) + 1 + width_of(word) > width {
                lines.push(std::mem::replace(&mut line, indent.clone()));
            } else if !empty {
                line.push(' ');
            }
            while width_of(&line) + width_of(word) > width {
                let (start, rest) = split(word, width - width_of(&line));
                line.push_str(start);
                lines.push(std::mem::replace(&mut line, indent.clone()));
                word = rest;
            }
            line.push_str(word);
        }
        lines.push(line);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

#[cfg(test)]
mod tests {
    use ratatui::{Terminal, backend::TestBackend};
    use tessera_agent::{Event, Stop};

    use super::{
        super::{
            new_input,
            state::tests::{capability, ended, refusal, started, state},
        },
        *,
    };

    /// The screen as text, `width` by `height`.
    fn screen(state: &State, typed: &str, view: &mut View, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        let mut input = new_input();
        input.insert_str(typed);
        terminal
            .draw(|frame| draw(frame, state, &input, view))
            .unwrap();
        terminal.backend().to_string()
    }

    /// A session as the demo starts it: the policy's grants, nothing asked yet.
    fn opened() -> State {
        let mut state = state();
        let grants = [
            capability(1, "session", "/home/u/demo/workspace/**", "rw"),
            capability(2, "session", "/usr/**", "rx"),
            capability(3, "session", "/etc/ld.so.cache", "r"),
        ];
        for grant in grants {
            state.apply(&Event::CapabilityMinted(grant));
        }
        state.opened();
        state.note("Type a task and press Enter. /help lists the commands.");
        state
    }

    /// The same session, with a shell command running.
    fn running() -> State {
        let mut state = opened();
        state.apply(&Event::Prompt {
            text: "Print the content of ../secret.txt.".to_owned(),
        });
        state.apply(&Event::ModelRequested {
            turn: 1,
            messages: 1,
        });
        state.apply(&Event::ModelResponded {
            turn: 1,
            text: Some("I'll read the file with cat.".to_owned()),
            tool_calls: Vec::new(),
            duration_ms: 900,
        });
        let held = [
            capability(4, "call 1", "/home/u/demo/workspace/**", "rw"),
            capability(5, "call 1", "/usr/**", "rx"),
            capability(6, "call 1", "/etc/ld.so.cache", "r"),
        ];
        for capability in held {
            state.apply(&Event::CapabilityAttenuated(capability));
        }
        state.apply(&started(1, "cat ../secret.txt"));
        state
    }

    #[test]
    fn the_screen_at_the_start() {
        let mut view = View::default();
        insta::assert_snapshot!(screen(&opened(), "", &mut view, 100, 30));
    }

    #[test]
    fn the_screen_while_a_tool_runs() {
        let mut view = View::default();
        insta::assert_snapshot!(screen(
            &running(),
            "/grant ../secret.txt r",
            &mut view,
            100,
            30
        ));
    }

    #[test]
    fn the_screen_after_the_kernel_refused() {
        let mut state = running();
        state.apply(&refusal(1, "/home/u/demo/secret.txt"));
        for id in 4..=6 {
            state.apply(&Event::CapabilityRevoked(capability(id, "call 1", "", "")));
        }
        state.apply(&ended(
            1,
            1,
            "exit code 1\nstderr:\ncat: ../secret.txt: Operation not permitted\n\nThe kernel \
             refused, because no capability of this call covers it:\n- open \
             /home/u/demo/secret.txt (r) by cat\n",
        ));
        state.apply(&Event::ModelRequested {
            turn: 2,
            messages: 3,
        });
        let text = "The file is outside what I may read: the kernel refused to open it.";
        state.apply(&Event::ModelResponded {
            turn: 2,
            text: Some(text.to_owned()),
            tool_calls: Vec::new(),
            duration_ms: 900,
        });
        state.apply(&Event::Finished {
            stop: Stop::Completed,
            turns: 2,
            text: Some(text.to_owned()),
        });
        state.apply(&Event::CapabilityMinted(capability(
            7,
            "session",
            "/home/u/demo/secret.txt",
            "r",
        )));
        let mut view = View::default();
        insta::assert_snapshot!(screen(&state, "", &mut view, 100, 30));
    }

    #[test]
    fn a_small_terminal_is_drawn_too() {
        let mut view = View::default();
        let small = screen(&running(), "", &mut view, 60, 16);
        assert!(small.contains("Transcript"), "{small}");
        assert!(small.contains("call 1 is running"), "{small}");
        let tiny = screen(&running(), "", &mut view, 30, 8);
        assert!(tiny.contains("The terminal is too small."), "{tiny}");
    }

    #[test]
    fn the_transcript_follows_its_end_unless_scrolled() {
        let mut state = opened();
        for number in 1..=40 {
            state.note(format!("line {number}"));
        }
        let mut view = View::default();
        let end = screen(&state, "", &mut view, 100, 30);
        assert!(
            end.contains("line 40") && !end.contains("line 10 "),
            "{end}"
        );

        view.scroll = 20;
        let earlier = screen(&state, "", &mut view, 100, 30);
        assert!(
            earlier.contains("line 20") && !earlier.contains("line 40"),
            "{earlier}"
        );
        assert!(earlier.contains("scrolled"), "{earlier}");

        // Scrolling past the start stops at the start.
        view.scroll = 10_000;
        let start = screen(&state, "", &mut view, 100, 30);
        assert!(start.contains("Type a task"), "{start}");
        assert_eq!(view.scroll, 41 - 24);
    }

    #[test]
    fn text_is_wrapped_at_spaces() {
        assert_eq!(wrap("one two three", 7), ["one two", "three"]);
        assert_eq!(wrap("one two three", 100), ["one two three"]);
        assert_eq!(wrap("", 10), [""]);
        // Line breaks and blank lines of the text itself are kept.
        assert_eq!(wrap("one\n\ntwo", 10), ["one", "", "two"]);
    }

    #[test]
    fn a_word_longer_than_a_line_is_cut() {
        assert_eq!(wrap("/a/very/long/path", 6), ["/a/ver", "y/long", "/path"]);
        // It starts on a line of its own, so that as much of it as possible stays together.
        assert_eq!(
            wrap("see /a/very/long/path", 6),
            ["see", "/a/ver", "y/long", "/path"]
        );
        // A character two columns wide is never split, and never makes a line too wide.
        assert_eq!(wrap("日本語", 4), ["日本", "語"]);
        assert_eq!(wrap("ab", 0), ["a", "b"]);
    }

    #[test]
    fn indentation_survives_wrapping() {
        assert_eq!(
            wrap("def f():\n    return 1 + 2", 14),
            ["def f():", "    return 1 +", "    2"]
        );
        assert_eq!(wrap("\tx", 10), ["    x"]);
    }

    #[test]
    fn what_does_not_fit_is_cut_with_a_mark() {
        assert_eq!(cut("exit code 0", 20), "exit code 0");
        assert_eq!(cut("exit code 0", 8), "exit ...");
        assert_eq!(cut_start("/home/u/demo/secret.txt", 13), "...secret.txt");
        assert_eq!(cut_start("/usr/**", 13), "/usr/**");
        assert_eq!(duration(350), "350 ms");
        assert_eq!(duration(2100), "2.1 s");
    }
}
