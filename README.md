# ai-repo-guard

A zero-dependency Python CLI tool that audits local repositories for:
- **Exposed secrets** (OpenAI, Anthropic, AWS, and GitHub tokens)
- **Open-source hygiene** (`README.md`, `LICENSE`, `.gitignore`, unignored `.env` files)
- **AI coding agent instruction bloat** (`CLAUDE.md`, `AGENTS.md`)

## Installation

Clone the repository (requires Python 3.8+):

    git clone https://github.com/YOUR_USERNAME/ai-repo-guard.git
    cd ai-repo-guard

## Usage

Audit the current directory:

    python guard.py .

Audit a specific project folder:

    python guard.py /path/to/your/project

## Running Tests

    python -m unittest discover tests

## Roadmap
- Add JSON output mode for CI/CD pipelines (GitHub Actions)
- Add custom regex rules via `.repoguard.json`
- Support pre-commit hook integration

## License

Released under the [MIT License](LICENSE).