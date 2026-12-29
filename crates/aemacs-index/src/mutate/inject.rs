//! Pure Org-mode, `CommonMark`/Markdown, and literal sentinel section
//! injection engine (`inject_section`).
//!
//! All transformations operate strictly in memory on `&str` buffers with zero
//! filesystem side effects.

use crate::doc::markup::{parse_markup_headings, resolve_unique_heading_path};
use crate::error::AxError;
use crate::tools::contracts::{DocMarkupFormat, HeadingAction, InjectionTarget};

/// Pure in-memory section or placeholder injection powering `inject_section`.
///
/// Supports both literal sentinel [`InjectionTarget::Placeholder`] replacement
/// and hierarchical [`InjectionTarget::Heading`] surgery for Emacs Org-mode
/// (`*`) and ATX Markdown (`#`) documents while ignoring headings inside fenced
/// code or verbatim blocks (` ``` `, `~~~`, `#+begin_src`, `#+begin_example`).
///
/// Returns `(updated_source, injections_applied)` on success.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if a placeholder
///   `token` is empty or `heading_path` is empty / contains blank segments.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if a placeholder is absent
///   or matches multiple times while `allow_multiple` is `false` (default), or
///   if the hierarchical `heading_path` cannot be resolved.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if an internal byte
///   offset or match-count conversion invariant fails.
pub fn apply_inject_section_str(
    source: &str,
    target: &InjectionTarget,
    content: &str,
) -> Result<(String, u32), AxError> {
    match target {
        InjectionTarget::Placeholder {
            token,
            allow_multiple,
        } => inject_placeholder(source, token, allow_multiple.unwrap_or(false), content),
        InjectionTarget::Heading {
            format,
            heading_path,
            action,
        } => inject_heading(source, *format, heading_path, *action, content),
    }
}

fn inject_placeholder(
    source: &str,
    token: &str,
    allow_multiple: bool,
    content: &str,
) -> Result<(String, u32), AxError> {
    if token.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "placeholder token must not be empty".to_owned(),
        });
    }

    let matches: Vec<(usize, usize)> = source
        .match_indices(token)
        .map(|(start, matched)| (start, start.saturating_add(matched.len())))
        .collect();

    if matches.is_empty() {
        return Err(AxError::TargetNotFound {
            target: format!("placeholder token '{token}' not found"),
        });
    }

    if matches.len() > 1 && !allow_multiple {
        return Err(AxError::TargetNotFound {
            target: format!(
                "placeholder token '{token}' matched {} times (ambiguous; set allow_multiple=true)",
                matches.len()
            ),
        });
    }

    let mut out = String::with_capacity(source.len());
    let mut cursor = 0_usize;
    for &(start, end) in &matches {
        let prefix = source
            .get(cursor..start)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: format!("invalid placeholder byte slice {cursor}..{start}"),
            })?;
        out.push_str(prefix);
        out.push_str(content);
        cursor = end;
    }

    let suffix = source
        .get(cursor..)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("invalid placeholder tail byte offset {cursor}"),
        })?;
    out.push_str(suffix);

    let count = u32::try_from(matches.len()).map_err(|_| AxError::InternalIoOrIndexError {
        message: "placeholder replacement count overflowed u32".to_owned(),
    })?;

    Ok((out, count))
}

fn inject_heading(
    source: &str,
    format: DocMarkupFormat,
    heading_path: &[String],
    action: HeadingAction,
    content: &str,
) -> Result<(String, u32), AxError> {
    let headings = parse_markup_headings(source, format)?;
    let matched_idx = resolve_unique_heading_path(&headings, format, heading_path)?;

    let target = headings
        .get(matched_idx)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "matched heading index out of bounds".to_owned(),
        })?;

    let body_start = target.line_end;
    let body_end = target.subtree_end_byte;

    let prefix = source
        .get(..body_start)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("invalid heading prefix slice ..{body_start}"),
        })?;
    let existing_body =
        source
            .get(body_start..body_end)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: format!("invalid heading body slice {body_start}..{body_end}"),
            })?;
    let suffix = source
        .get(body_end..)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("invalid heading suffix slice {body_end}.."),
        })?;

    let has_following_heading = body_end < source.len();
    let heading_has_newline = prefix.ends_with('\n');
    let new_body = compose_heading_body(
        existing_body,
        content,
        action,
        has_following_heading,
        heading_has_newline,
    );

    let mut out = String::with_capacity(
        prefix
            .len()
            .saturating_add(new_body.len())
            .saturating_add(suffix.len())
            .saturating_add(1),
    );
    out.push_str(prefix);
    if !heading_has_newline && !new_body.is_empty() {
        out.push('\n');
    }
    out.push_str(&new_body);
    out.push_str(suffix);

    Ok((out, 1))
}

fn compose_heading_body(
    existing_body: &str,
    content: &str,
    action: HeadingAction,
    has_following_heading: bool,
    heading_has_newline: bool,
) -> String {
    match action {
        HeadingAction::ReplaceBody => {
            let mut body = content.to_owned();
            if !body.is_empty()
                && !body.ends_with('\n')
                && (has_following_heading || existing_body.ends_with('\n') || !heading_has_newline)
            {
                body.push('\n');
            }
            body
        }
        HeadingAction::AppendBody => {
            if content.is_empty() {
                return existing_body.to_owned();
            }

            if existing_body.trim().is_empty() {
                let mut body = content.to_owned();
                if !body.ends_with('\n')
                    && (has_following_heading
                        || existing_body.ends_with('\n')
                        || !heading_has_newline)
                {
                    body.push('\n');
                }
                return body;
            }

            let trimmed_existing = existing_body.trim_end_matches(['\r', '\n']);
            let trailing_eols = existing_body
                .get(trimmed_existing.len()..)
                .unwrap_or_default();

            let mut body = String::with_capacity(
                existing_body
                    .len()
                    .saturating_add(content.len())
                    .saturating_add(2),
            );
            body.push_str(trimmed_existing);
            body.push('\n');
            body.push_str(content.trim_end_matches(['\r', '\n']));

            if !trailing_eols.is_empty() {
                body.push_str(trailing_eols);
            } else if content.ends_with('\n') || has_following_heading {
                body.push('\n');
            }
            body
        }
        HeadingAction::PrependBody => {
            if content.is_empty() {
                return existing_body.to_owned();
            }

            let mut body = String::with_capacity(
                existing_body
                    .len()
                    .saturating_add(content.len())
                    .saturating_add(2),
            );
            body.push_str(content);
            if !content.ends_with('\n') && (!existing_body.is_empty() || has_following_heading) {
                body.push('\n');
            }
            body.push_str(existing_body);
            body
        }
    }
}

#[cfg(test)]
mod tests {
    use super::apply_inject_section_str;
    use crate::tools::contracts::{DocMarkupFormat, HeadingAction, InjectionTarget};

    #[test]
    fn placeholder_replaces_single_and_fails_closed_on_missing_or_duplicate()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = "Header\n<!-- SLOT -->\nFooter\n";
        let target = InjectionTarget::Placeholder {
            token: "<!-- SLOT -->".to_owned(),
            allow_multiple: None,
        };
        let (out, count) = apply_inject_section_str(src, &target, "Injected")?;
        assert_eq!(count, 1);
        assert_eq!(out, "Header\nInjected\nFooter\n");

        // Missing sentinel -> exit 6
        let missing = InjectionTarget::Placeholder {
            token: "<!-- MISSING -->".to_owned(),
            allow_multiple: Some(false),
        };
        let err = apply_inject_section_str(src, &missing, "X")
            .err()
            .ok_or("expected missing placeholder error")?;
        assert_eq!(err.exit_code(), 6);

        // Duplicate sentinel with allow_multiple == false -> exit 6
        let dup_src = "A <!-- X --> B <!-- X --> C";
        let dup_target = InjectionTarget::Placeholder {
            token: "<!-- X -->".to_owned(),
            allow_multiple: Some(false),
        };
        let err = apply_inject_section_str(dup_src, &dup_target, "Y")
            .err()
            .ok_or("expected duplicate placeholder error")?;
        assert_eq!(err.exit_code(), 6);

        // Duplicate sentinel with allow_multiple == true -> succeeds
        let multi_target = InjectionTarget::Placeholder {
            token: "<!-- X -->".to_owned(),
            allow_multiple: Some(true),
        };
        let (multi_out, multi_count) = apply_inject_section_str(dup_src, &multi_target, "Y")?;
        assert_eq!(multi_count, 2);
        assert_eq!(multi_out, "A Y B Y C");

        // Empty token -> exit 2
        let empty = InjectionTarget::Placeholder {
            token: String::new(),
            allow_multiple: Some(true),
        };
        let err = apply_inject_section_str(src, &empty, "Y")
            .err()
            .ok_or("expected empty token error")?;
        assert_eq!(err.exit_code(), 2);

        Ok(())
    }

    #[test]
    fn org_nested_heading_strips_todo_priority_tags_and_ignores_fenced_blocks()
    -> Result<(), Box<dyn std::error::Error>> {
        let org = "\
* TODO [#A] Parent :core:arch:
#+begin_src org
* Fake Root
** Child
fake body inside src block
#+end_src
#+begin_example
** Child
fake body inside example
#+end_example
** IN_PROGRESS [#B] Child :backend:
Old child body.
** Sibling
Sibling content stays intact.
* Next Top
Top sibling stays intact.
";

        let target = InjectionTarget::Heading {
            format: DocMarkupFormat::Org,
            heading_path: vec!["Parent".to_owned(), "Child".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let (replaced, count) = apply_inject_section_str(org, &target, "New child body.")?;
        assert_eq!(count, 1);
        assert!(replaced.contains("* Fake Root\n** Child\nfake body inside src block"));
        assert!(replaced.contains("#+begin_example\n** Child\nfake body inside example"));
        assert!(
            replaced.contains("** IN_PROGRESS [#B] Child :backend:\nNew child body.\n** Sibling")
        );
        assert!(replaced.contains("** Sibling\nSibling content stays intact.\n"));
        assert!(!replaced.contains("Old child body."));

        let append_target = InjectionTarget::Heading {
            format: DocMarkupFormat::Org,
            heading_path: vec!["Parent".to_owned(), "Child".to_owned()],
            action: HeadingAction::AppendBody,
        };
        let (appended, count) =
            apply_inject_section_str(&replaced, &append_target, "Second line.")?;
        assert_eq!(count, 1);
        assert!(appended.contains(
            "** IN_PROGRESS [#B] Child :backend:\nNew child body.\nSecond line.\n** Sibling"
        ));
        Ok(())
    }

    #[test]
    fn markdown_nested_heading_ignores_backtick_fences_and_supports_all_actions()
    -> Result<(), Box<dyn std::error::Error>> {
        let md = "\
# Parent
```markdown
# Parent
## Child
Inside fence!
```
## Child
Initial body.

## Sibling
Do not touch me.
";

        let append = InjectionTarget::Heading {
            format: DocMarkupFormat::Markdown,
            heading_path: vec!["Parent".to_owned(), "Child".to_owned()],
            action: HeadingAction::AppendBody,
        };
        let (after_append, count) = apply_inject_section_str(md, &append, "Appended line.")?;
        assert_eq!(count, 1);
        assert!(after_append.contains("```markdown\n# Parent\n## Child\nInside fence!\n```"));
        assert!(after_append.contains("## Child\nInitial body.\nAppended line.\n\n## Sibling"));
        assert!(after_append.contains("## Sibling\nDo not touch me.\n"));

        let prepend = InjectionTarget::Heading {
            format: DocMarkupFormat::Markdown,
            heading_path: vec!["Parent".to_owned(), "Child".to_owned()],
            action: HeadingAction::PrependBody,
        };
        let (after_prepend, count) =
            apply_inject_section_str(&after_append, &prepend, "Prepended line.")?;
        assert_eq!(count, 1);
        assert!(
            after_prepend
                .contains("## Child\nPrepended line.\nInitial body.\nAppended line.\n\n## Sibling")
        );

        // Missing heading -> exit 6
        let missing = InjectionTarget::Heading {
            format: DocMarkupFormat::Markdown,
            heading_path: vec!["Parent".to_owned(), "NonExistent".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let err = apply_inject_section_str(md, &missing, "X")
            .err()
            .ok_or("expected missing heading error")?;
        assert_eq!(err.exit_code(), 6);
        Ok(())
    }

    #[test]
    fn heading_at_eof_without_newline_uppercase_org_blocks_and_tilde_fences()
    -> Result<(), Box<dyn std::error::Error>> {
        // Org uppercase BEGIN_SRC + heading at EOF with no trailing newline
        let org_eof = "* Root\n#+BEGIN_SRC org\n** Leaf\n#+END_SRC\n** Leaf";
        let target = InjectionTarget::Heading {
            format: DocMarkupFormat::Org,
            heading_path: vec!["Root".to_owned(), "Leaf".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let (out, count) = apply_inject_section_str(org_eof, &target, "Fresh leaf body")?;
        assert_eq!(count, 1);
        assert_eq!(
            out,
            "* Root\n#+BEGIN_SRC org\n** Leaf\n#+END_SRC\n** Leaf\nFresh leaf body\n"
        );

        // Markdown tilde fence + closing hashes
        let md_tilde = "# Top\n~~~md\n## Target\n~~~\n## Target ##\nOld\n";
        let md_target = InjectionTarget::Heading {
            format: DocMarkupFormat::Markdown,
            heading_path: vec!["Top".to_owned(), "Target".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let (md_out, md_count) = apply_inject_section_str(md_tilde, &md_target, "New")?;
        assert_eq!(md_count, 1);
        assert_eq!(md_out, "# Top\n~~~md\n## Target\n~~~\n## Target ##\nNew\n");

        // Wrong parent path fails closed with exit 6
        let wrong_parent = InjectionTarget::Heading {
            format: DocMarkupFormat::Org,
            heading_path: vec!["Other".to_owned(), "Leaf".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let err = apply_inject_section_str(org_eof, &wrong_parent, "X")
            .err()
            .ok_or("expected wrong parent to fail")?;
        assert_eq!(err.exit_code(), 6);

        Ok(())
    }
}
