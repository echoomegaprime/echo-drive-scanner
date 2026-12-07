# Drive Scanner engineering instructions

Read the repository's [library-first protocol](CLAUDE.md) before writing a function. Use the existing public record serializers in `dashboard/security.py` when changing dashboard responses.

Exercise scanner changes with synthetic files and a temporary database. Check the JSON returned by the dashboard as well as the stored records. Run the repository tests with `python -m pytest` from the repository root.
