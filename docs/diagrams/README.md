# Diagrams

This folder holds the figures used in the documentation. Each figure is an SVG file that GitHub shows inline, and each has an HTML source in [`src/`](src/) that is the copy to edit. A figure is a claim about the code, like any other sentence in the docs: when the code changes, the figure changes with it.

| Figure | Used in | What it shows |
|---|---|---|
| [overview.svg](overview.svg) | [README](../../README.md#architecture) | The default stack: Vaultwarden, Ferrowarden, the agent, the target and the operator |
| [components.svg](components.svg) | [Architecture](../architecture.md#components) | Every component, the trust domain and which side holds which secret |
| [forward.svg](forward.svg) | [Architecture](../architecture.md#data-flow) | A forwarded request in nine steps (the short form) |
| [forward-checks.svg](forward-checks.svg) | [Architecture](../architecture.md#the-life-of-a-forwarded-request-in-code-order) | The checks of a forwarded request in the order `src/api/forward.rs` runs them |
| [approval-flow.svg](approval-flow.svg) | [Human approval](../approvals.md#the-approval-flow) | Every outcome of a request whose credential needs approval |
| [session-life.svg](session-life.svg) | [Captured sessions](../sessions.md#the-life-of-a-session) | How a session is captured, used and ended |
| [mcp-bridge.svg](mcp-bridge.svg) | [MCP server](../mcp.md) | Where `ferrowarden-mcp` sits between the agent harness and Ferrowarden |
| [tls-pangolin.svg](tls-pangolin.svg) | [TLS](../tls.md#pangolin) | TLS ending at Pangolin, with plain HTTP only on the same host |
| [ci-pipeline.svg](ci-pipeline.svg) | [CI/CD](../cicd.md#what-the-pipeline-needs-to-do) | The stages a CI pipeline needs |

Where a page had a Mermaid diagram, the Mermaid text stays under the figure in a collapsed block, as a text version. Change both together.

## Style

The figures use the [diagram-design](https://github.com/cathrynlavery/diagram-design) conventions with a Ferrowarden profile taken from the brand kit in [`branding/`](../../branding/): Paper background, Iron text, Steel for secondary lines, and Copper (darkened to `#A85A2E` so it reads as text) on the one or two things a figure is about. Text is Inter where it is installed and the system sans-serif and monospace faces elsewhere: GitHub shows an SVG through `<img>`, which loads no web fonts. The figures carry no logo.

- A box is a component or a step; a dashed box is optional. A dashed Copper outline is a trust boundary.
- A blue-grey (link) arrow carries a credential value to a target. A dashed arrow is a response or an answer.
- Labels name credentials and keys; they never show a value.

## Changing a figure

1. Edit the SVG inside `src/<name>.html` and open the file in a browser to check it.
2. Export the SVG next to this file. With the diagram-design plugin installed, from its skill directory:

   ```sh
   python scripts/self_check.py --offline <repo>/docs/diagrams/src/<name>.html
   python scripts/verify_geometry.py <repo>/docs/diagrams/src/<name>.html
   python scripts/export_svg.py <repo>/docs/diagrams/src/<name>.html <repo>/docs/diagrams/<name>.svg --system-fonts
   ```

3. Update the image's alt text in the page that uses it, so that it still says what the figure says.

The file [`.diagram-design`](../../.diagram-design) at the root of the repository selects the `ferrowarden` profile for diagram-design. The profile itself lives with the plugin user's settings (`~/.diagram-design/profiles/ferrowarden.md`), not in this repository; the colours and type above are what it sets.
