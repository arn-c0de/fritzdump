# Contributing to FritzDump

Use [Discussions](https://github.com/arn-c0de/fritzdump/discussions) for questions, setup help, and ideas. For security concerns, follow the [security policy](SECURITY.md).

## Report a bug

Open an [issue](https://github.com/arn-c0de/fritzdump/issues) with the command you ran, what you expected, and what happened. Include your FritzDump version or commit. For router-specific problems, include your FRITZ!Box model and FRITZ!OS version.

Replace private values with examples before posting commands or error messages. Keep passwords, session IDs, packet captures, and your `.env` file private.

## Send a change

1. Fork the repository and create a branch for your change.
2. Make the change and update the README if usage changes.
3. Run these checks from the repository root.

   ```sh
   python3 -m unittest -v
   python3 -m py_compile fritzdump.py
   bash -n run.sh
   ```

4. Open a pull request explaining what changed and how you tested it. If you tested with a router, mention its model and firmware version.
