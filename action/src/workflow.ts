// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { randomUUID } from "node:crypto";
import { appendFileSync } from "node:fs";

/**
 * The runner protocol and the host seams.
 *
 * Everything the Action needs from outside (the environment, the network) is a field of
 * `Host`, so tests can run the real code against a fake of GitHub. `Workflow` is the other
 * direction: outputs, annotations and the step summary, written the way the runner reads
 * them, with no dependency on `@actions/core`.
 */

export type Host = {
  env: Readonly<Record<string, string | undefined>>;
  /** Where relative paths resolve when `GITHUB_WORKSPACE` is not set. */
  cwd: string;
  fetch: typeof fetch;
  /** Standard output: the runner reads workflow commands from it. */
  stdout(text: string): void;
};

export function processHost(): Host {
  return {
    env: process.env,
    cwd: process.cwd(),
    fetch: globalThis.fetch,
    stdout: (text) => void process.stdout.write(text),
  };
}

/** A failure with a message meant for the user: reported as an error annotation, exit 1. */
export class ActionError extends Error {
  override name = "ActionError";
}

const escapeData = (text: string) => text.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");

export type Workflow = ReturnType<typeof createWorkflow>;

export function createWorkflow(host: Host) {
  const command = (name: string, message: string) => {
    host.stdout(`::${name}::${escapeData(message)}\n`);
  };

  /** Print lines with every workflow command switched off, in one window per call. */
  const untrusted = (lines: readonly string[]) => {
    if (lines.length === 0) return;
    const token = randomUUID().replaceAll("-", "");
    const text = lines.join("\n").replace(/\r\n|\r|\u2028|\u2029|\u0085/g, "\n");
    host.stdout(`::stop-commands::${token}\n${text}\n::${token}::\n`);
  };

  return {
    /**
     * A plain log line. Some of what is logged (paths, reasons quoting an API answer) comes
     * from a pull request or the network, and the runner reads workflow commands in both
     * syntaxes (`::cmd::`, and the legacy `##[cmd]` anywhere in a line). Pattern-matching
     * that is fragile, so the text is printed inside a `stop-commands` window with an
     * unguessable token: the runner processes no command until the token is echoed back.
     */
    log(line: string) {
      untrusted([line]);
    },
    /** Have the runner hide a value (a token) from every log line from now on. */
    mask(value: string) {
      if (value !== "") command("add-mask", value);
    },
    notice(message: string) {
      command("notice", message);
    },
    warning(message: string) {
      command("warning", message);
    },
    error(message: string) {
      command("error", message);
    },
    setOutput(name: string, value: string) {
      const file = host.env.GITHUB_OUTPUT;
      if (!file) {
        this.log(`output ${name}=${value}`);
        return;
      }
      // The heredoc form carries any value; the delimiter is random so a value cannot close it.
      const delimiter = `arkwarden_blastmap_${randomUUID()}`;
      appendFileSync(file, `${name}<<${delimiter}\n${value}\n${delimiter}\n`);
    },
    summary(markdown: string) {
      const file = host.env.GITHUB_STEP_SUMMARY;
      if (file) appendFileSync(file, `${markdown}\n`);
    },
  };
}
