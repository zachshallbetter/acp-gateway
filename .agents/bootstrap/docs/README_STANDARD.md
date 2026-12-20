# Project README Standard

**Status:** Bootstrap documentation requirement  
**Scope:** Human-readable entry pages created or adopted by Formal Project Bootstrap.

A README is the project's entry point, not a second authority system. It should orient a reader, point to the canonical sources, and report only what the repository can support.

## Opening layout

1. Use one H1 with the project’s display name and established capitalization and spacing. Use the repository slug in URLs and commands. For example, write “Reflective Rust” as the title and `reflective-rust` in a clone URL.
2. Start the first paragraph with a bold sentence that states the purpose, followed by a brief explanation in plain text.
3. Group verified release, DOI or citation, and CI badges in the first row. Put license, package or workspace version, and project status in the second. Link each badge to its source and omit fields and rows without supporting evidence.
4. Add a brief blockquote when versioning, maturity, or a support boundary affects how readers should use the project.
5. Use the first section to explain the project’s main idea or direct readers to their first task.

Place a fitted, color Projections diagram where it helps explain architecture, a data path, or a workflow. Link the diagram’s sources and regeneration command. Use animation when the sequence matters and include a reduced-motion still. Keep change comparisons with their pull requests or in linked examples.

## Required content

Every project README SHOULD contain:

1. One descriptive top-level title and a concise, factual opening summary.
2. The project's purpose and scope, linked to `.agents/project/intent.md` where present.
3. A quick start or clear first-reading path. List only commands that exist and are appropriate for the project.
4. A repository map that identifies canonical specifications, implementation, records, and tests when those exist.
5. Verification instructions that distinguish structural checks, implementation tests, and empirical evaluation.
6. Current status, material limitations, and non-goals. Do not infer implementation, test, review, or empirical status from plans or scaffolding.
7. License and citation information when the project declares them; do not invent either.

Use a single `#` heading. Keep headings descriptive, avoid duplicate title headings, and retain project-specific terminology where it improves accuracy. A protocol, research corpus, library, and application need not use identical section names or claim the same kinds of maturity.

## Generated project entry page

For a new project, the initializer uses the supplied display name in the H1 and the project ID in the setup note. The page links to intent, profile, bootstrap sequence, and the validator. Add project-specific badges, diagrams, and maturity claims when the repository has evidence to support them.

## Existing-project adoption

Existing README files are preserved. Validation reports missing entry-point elements as warnings in existing-project mode. Reconcile or edit the README under the project's existing authority; bootstrap does not overwrite it to satisfy this standard.

Use the opening layout across projects. Adapt the subsequent terminology and sections to the project’s content.
