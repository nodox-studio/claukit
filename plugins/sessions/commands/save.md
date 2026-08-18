---
description: 💾 SAVE the session — writes the state into the project and leaves a startup prompt
argument-hint: [optional note or title]
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/save.sh"), Read, Write, Edit
---
!`bash "${CLAUDE_PLUGIN_ROOT}/scripts/save.sh"`

User's optional note/title: **$ARGUMENTS**

Write everything below in the language printed as `OUTPUT_LANGUAGE` above. If it says
`en`, write in English.

You are **saving this session's context** so it can be picked up in another window. Use the
paths the block above printed, and check `MODE` (solo | collaborative). Do this:

0. **If the block says `NO_PROJECT`**: this directory isn't inside any project, so there's
   nowhere to save. Ask the user in one line which folder they want this session's brain in,
   create it there and carry on normally. **Don't invent a path.**

1. **Auto title (1-4 words).** Infer the project or main topic of this window, recognisable
   to the user (e.g. "Atlas architecture tree", not "Work session"). If there's no project
   name yet, make a short one up. If the user passed a note, use it as a hint. Also produce
   a kebab-case `slug`.

2. **Project backlog** (`BACKLOG`). Edit it:
   - **## Does** — what was completed this session (bullets).
   - **## Pendings** — what's left, as `- [ ]`. In collaborative mode, prefix each task with
     its area tag: `[UX]`, `[UI]`, `[DEV]`, `[SEO]`, `[RESEARCH]`…
   - **## Decisions** — **open** decisions (waiting on the user), STRUCTURED, one per line,
     with options and a recommendation, so `/continue` can turn them into a form. Format:
     `- [ ] <question> · options: <A (rec.)> / <B> / <C>`.
   Keep what was there; add and update, don't duplicate.
   **Rotation (context control):** leave only the **last 3 sessions** under `## Does` and
   move older ones to `BRAIN/archive.md` (create it if missing, same format, newest first).
   Same for `- [x]` items already counted in Does. **Closed** decisions that are living
   rules ("don't reopen") stay; their long narrative can go to the archive.

3. **Live context.** If `BRAIN/context.md` exists, update its "Current state", "Next
   milestone" and — if there were new decisions — "Live decisions" sections, one line per
   decision linking its ADR. Dense but short; update the frontmatter `updated` too.

4. **Collaborative mode only — decisions TAKEN become ADRs.** Every decision closed this
   session becomes a file in `DECISIONS_DIR`, numbered sequentially (see the existing list
   printed above): `NNNN-<short-slug>.md`. Use that folder's `0000-template.md` (frontmatter
   `type/status/areas/owner/updated` + Context/Decision/Consequences, ~40 lines max). Always
   link with **relative Markdown links**, never wikilinks.

5. **Project resume memory.** Update (or create) `MEMORY_DIR/<project>-resume.md` with the
   live state (absolute date + what to do on return), and its line in `MEMORY.md`. Follow
   the format of the memories already there. Don't duplicate if one exists for the project:
   update it. (This is personal and local; same in both modes.)
   **It's a snapshot, not a diary:** it holds ONLY the current state (~30-40 lines max) —
   previous sessions are REPLACED, not stacked underneath. History already lives in the
   backlog, the archive and git.

6. **Session log entry.** Write a new file `SESSIONS_DIR/<STAMP>_<slug>.md` in exactly this
   format (in collaborative mode also include `owner:` and `areas:` in the frontmatter, with
   `PERSON` as owner):
   ```
   ---
   title: <1-4 word title>
   project: <project slug>
   path: <PROJECT_PATH>
   date: <TIMESTAMP>
   owner: <PERSON — collaborative only>
   areas: [<areas touched — collaborative only>]
   ---

   ## Context
   <3-6 lines: what was being worked on and why>

   ## Does
   <done this session>

   ## Pendings
   <what's left>

   ## Decisions
   <open decisions, STRUCTURED: `- [ ] <question> · options: <A (rec.)> / <B>`. If none,
   write "(none)".>

   ## Startup prompt
   ```
   <prompt ADDRESSED TO CLAUDE (imperative), meant for Claude to read and start on its own:
   which memories to read, project, key paths, state, and the steps to run. Do NOT put the
   open decisions inside the step list as text; refer to them. ALWAYS close with this
   literal line:
   "Before touching anything: if there are open decisions, show them to me as a form
   (AskUserQuestion), one question per decision with its options; if there are none, start
   directly. Only fall back to plain text if they're too long for a form.">
   ```
   ```

7. **Collaborative mode only — index and commit.**
   - Update `INDEX` (`brain/index.md`): one line per new or moved document (session, ADR,
     area doc), with a **relative link** and a hook of ≤10 words. Don't duplicate lines;
     rotate old entries in "Recent sessions" (max 5 per person).
   - Suggest the user commits the brain (`git add brain/ && git commit`) so the team sees it.
     **Don't do it yourself without their confirmation.**

8. **Confirm in 1-2 lines**: `💾 Saved — <title>` + show them the startup prompt block to
   copy. Remind them they can list and resume with `/continue`.
