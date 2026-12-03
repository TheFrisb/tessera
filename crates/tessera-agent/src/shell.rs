//! Splitting a shell command line into the words a shell would see. A reading aid, not a
//! shell: it gives up on what it cannot follow (command substitution, here-documents).

use std::mem;

/// Quotes and escapes are removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Word {
    pub(crate) text: String,
    pub(crate) role: Role,
    /// Contains a `$` the shell would expand: the text is not what the program receives.
    pub(crate) expands: bool,
    /// Contains `*`, `?` or `[` outside quotes: the shell replaces the word by matching names.
    pub(crate) globs: bool,
    /// Contains `{a,b}` outside quotes: `bash` makes several words of it.
    pub(crate) braces: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Plain,
    /// The file after `<`.
    ReadFrom,
    /// The file after `>` or `>>`.
    WriteTo,
}

/// Splits `line` into simple commands: `a | b && c; d` gives four. Fails, with a message for
/// the model, on what cannot be read off the text.
pub(crate) fn split(line: &str) -> Result<Vec<Vec<Word>>, String> {
    let mut splitter = Splitter::default();
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\'' => loop {
                // A quote starts a word even if nothing is between it and the closing one.
                splitter.word.get_or_insert_default();
                match chars.next() {
                    Some('\'') => break,
                    Some(quoted) => splitter.push(quoted),
                    None => return Err("a quote is not closed".to_owned()),
                }
            },
            '"' => loop {
                splitter.word.get_or_insert_default();
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => splitter.push(chars.next().unwrap_or('\\')),
                    Some('`') => return Err(SUBSTITUTION.to_owned()),
                    Some('$') if chars.peek() == Some(&'(') => return Err(SUBSTITUTION.to_owned()),
                    Some('$') => splitter.push_expansion(),
                    Some(quoted) => splitter.push(quoted),
                    None => return Err("a quote is not closed".to_owned()),
                }
            },
            '\\' => match chars.next() {
                // A backslash before a line break joins the two lines.
                Some('\n') | None => {}
                Some(escaped) => splitter.push(escaped),
            },
            '`' => return Err(SUBSTITUTION.to_owned()),
            '$' if chars.peek() == Some(&'(') => return Err(SUBSTITUTION.to_owned()),
            '$' => splitter.push_expansion(),
            '#' if splitter.word.is_none() => {
                while chars.next_if(|&next| next != '\n').is_some() {}
            }
            ' ' | '\t' => splitter.end_word(),
            // `&>` redirects, it does not separate.
            '&' if chars.peek() == Some(&'>') => splitter.end_word(),
            '\n' | ';' | '|' | '&' | '(' | ')' => splitter.end_command(),
            '<' | '>' => {
                splitter.begin_redirection();
                if chars.peek() == Some(&'(') {
                    return Err(SUBSTITUTION.to_owned());
                }
                if character == '<' && chars.peek() == Some(&'<') {
                    return Err("a here-document cannot be checked".to_owned());
                }
                // `>>` appends and `>|` overwrites: both write.
                chars.next_if(|&next| character == '>' && (next == '>' || next == '|'));
                // `>&2` names a descriptor, `>&file` a file. `end_word` tells them apart.
                let descriptor = chars.next_if_eq(&'&').is_some();
                splitter.next_role = match (character, descriptor) {
                    (_, true) => Some(Pending::DescriptorOrFile),
                    ('<', false) => Some(Pending::Role(Role::ReadFrom)),
                    (_, false) => Some(Pending::Role(Role::WriteTo)),
                };
            }
            other => splitter.push_bare(other),
        }
    }
    splitter.end_command();
    Ok(splitter.commands)
}

const SUBSTITUTION: &str = "a command inside a command (`...` or $(...)) cannot be checked";

#[derive(Default)]
struct Splitter {
    commands: Vec<Vec<Word>>,
    words: Vec<Word>,
    /// The word being read. `None` between words, so that `''` is an empty word and not none.
    word: Option<Reading>,
    /// What the next word is, if a redirection operator has just been read.
    next_role: Option<Pending>,
}

enum Pending {
    Role(Role),
    DescriptorOrFile,
}

#[derive(Default)]
struct Reading {
    text: String,
    expands: bool,
    globs: bool,
    /// How far a brace expansion has been seen: nothing, `{`, `{` and a comma, all of it.
    brace: Brace,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Brace {
    #[default]
    None,
    Open,
    Comma,
    Closed,
}

impl Splitter {
    /// Adds a character that stood in quotes or behind a backslash: it is text and no more.
    fn push(&mut self, character: char) {
        self.word.get_or_insert_default().text.push(character);
    }

    /// Adds a character that stood bare, where the shell gives some characters a meaning.
    fn push_bare(&mut self, character: char) {
        let word = self.word.get_or_insert_default();
        word.text.push(character);
        match (character, word.brace) {
            ('*' | '?' | '[', _) => word.globs = true,
            ('{', Brace::None) => word.brace = Brace::Open,
            (',', Brace::Open) => word.brace = Brace::Comma,
            ('}', Brace::Comma) => word.brace = Brace::Closed,
            _ => {}
        }
    }

    fn push_expansion(&mut self) {
        let word = self.word.get_or_insert_default();
        word.text.push('$');
        word.expands = true;
    }

    fn end_word(&mut self) {
        let Some(read) = self.word.take() else {
            return;
        };
        let text = read.text;
        let role = match self.next_role.take() {
            None => Role::Plain,
            Some(Pending::Role(role)) => role,
            Some(Pending::DescriptorOrFile) if is_descriptor(&text) => return,
            Some(Pending::DescriptorOrFile) => Role::WriteTo,
        };
        self.words.push(Word {
            text,
            role,
            expands: read.expands,
            globs: read.globs,
            braces: read.brace == Brace::Closed,
        });
    }

    fn end_command(&mut self) {
        self.end_word();
        self.next_role = None;
        if !self.words.is_empty() {
            self.commands.push(mem::take(&mut self.words));
        }
    }

    /// A number directly before `<` or `>` is the descriptor being redirected, as in `2>`, and
    /// not a word of the command.
    fn begin_redirection(&mut self) {
        if self
            .word
            .as_ref()
            .is_some_and(|word| is_descriptor(&word.text))
        {
            self.word = None;
        } else {
            self.end_word();
        }
    }
}

fn is_descriptor(text: &str) -> bool {
    text == "-" || (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each word with a mark: `<` read, `>` write, `$` expands, `*` matches file names, `{`
    /// makes several words.
    fn shown(line: &str) -> Vec<Vec<String>> {
        split(line)
            .unwrap()
            .into_iter()
            .map(|command| {
                command
                    .into_iter()
                    .map(|word| {
                        let role = match word.role {
                            Role::Plain => "",
                            Role::ReadFrom => "<",
                            Role::WriteTo => ">",
                        };
                        let expands = if word.expands { "$" } else { "" };
                        let globs = if word.globs { "*" } else { "" };
                        let braces = if word.braces { "{" } else { "" };
                        format!("{role}{expands}{globs}{braces}{}", word.text)
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn words_are_split_at_blanks_and_commands_at_operators() {
        assert_eq!(
            shown("ls -l src | grep  rs && echo ok; wc -l\npwd &"),
            [
                vec!["ls", "-l", "src"],
                vec!["grep", "rs"],
                vec!["echo", "ok"],
                vec!["wc", "-l"],
                vec!["pwd"]
            ]
        );
    }

    #[test]
    fn quotes_and_escapes_are_removed_and_keep_their_content_together() {
        assert_eq!(
            shown(r#"echo 'a b' "c d" e\ f '' "g\"h" 'i;j|k'"#),
            [vec!["echo", "a b", "c d", "e f", "", "g\"h", "i;j|k"]]
        );
    }

    #[test]
    fn redirections_mark_the_file_and_drop_descriptors() {
        assert_eq!(
            shown("sort < in.txt > out.txt 2>> err.log 2>&1 >&2 &> all.log 2>/dev/null"),
            [vec![
                "sort",
                "<in.txt",
                ">out.txt",
                ">err.log",
                ">all.log",
                ">/dev/null"
            ]]
        );
        assert_eq!(shown("echo 2 >x >&y"), [vec!["echo", "2", ">x", ">y"]]);
    }

    #[test]
    fn expansions_are_marked_unless_single_quoted() {
        assert_eq!(
            shown(r#"cat $HOME/a "$dir/b" '$c' ${d}"#),
            [vec!["cat", "$$HOME/a", "$$dir/b", "$c", "$${d}"]]
        );
    }

    #[test]
    fn patterns_and_braces_are_marked_where_the_shell_would_expand_them() {
        assert_eq!(
            shown(r#"ls *.rs 's*' "a?" b\* src/[ab].rs"#),
            [vec!["ls", "**.rs", "s*", "a?", "b*", "*src/[ab].rs"]]
        );
        // Braces need a comma between them, and `find`'s `{}` is none.
        assert_eq!(
            shown(r"cat {a,b} '{c,d}' {} {e} x{f,g}y { a, }"),
            [vec![
                "cat", "{{a,b}", "{c,d}", "{}", "{e}", "{x{f,g}y", "{", "a,", "}"
            ]]
        );
    }

    #[test]
    fn comments_are_skipped() {
        assert_eq!(
            shown("ls # not; this\npwd a#b"),
            [vec!["ls"], vec!["pwd", "a#b"]]
        );
    }

    #[test]
    fn what_cannot_be_followed_is_an_error() {
        for line in [
            "cat `echo /etc/shadow`",
            "cat $(echo /etc/shadow)",
            r#"cat "$(echo /etc/shadow)""#,
            "cat \"`x`\"",
            "diff <(ls) a",
            "cat << EOF",
            "echo 'open",
            "echo \"open",
        ] {
            assert!(split(line).is_err(), "{line}");
        }
        // Inside single quotes all of it is plain text.
        assert_eq!(shown("echo '$(x) `y`'"), [vec!["echo", "$(x) `y`"]]);
    }
}
