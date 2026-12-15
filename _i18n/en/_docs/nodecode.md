## Using Frida from an AI agent with Nodecode

[Nodecode](https://nodecode.ai) is an open-source AI agent for the terminal.
It can drive Frida through the [Frida MCP](https://github.com/dnakov/frida-mcp)
server, so you can ask for a process to be inspected, hooked or traced in plain
language.

## Install

Install the Frida MCP server (it needs Python 3.8+ and Frida 16+):

```bash
pip install frida-mcp
```

Install Nodecode on Linux or macOS:

```bash
curl -fsSL https://nodecode.ai/install.sh | sh
```

## Configure the MCP server

Add the Frida MCP server to Nodecode's config file `~/.nodecode/config.jsonc`:

```json
{
  "mcp": {
    "servers": {
      "frida": { "command": "frida-mcp" }
    }
  }
}
```

## Use it

Start Nodecode in the terminal:

```bash
nodecode
```

Then ask, for example:

- "List the USB devices and the processes on the device"
- "Attach to com.example.app and log the arguments of every call to open"

Nodecode starts the `frida-mcp` server, calls its tools (process management,
script injection, an interactive JavaScript REPL) and reports what it finds.

Nodecode can also run commands in its shell, so an agent can call `frida`,
`frida-trace` or `frida-ps` directly.
