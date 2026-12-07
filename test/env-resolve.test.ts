import { assert, describe, it } from "@effect/vitest"
import { readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { sandbox } from "./sandbox.js"

// Records the references it was asked for, then runs the child with fictional values.
const op = `#!/bin/sh
printf '%s\\n' "$1" >> "$HOME/op.log"
[ "$1" = "run" ] || exit 71
printf '%s\\n%s\\n' "$TWO_PASSWORD_SECRET_0" "$TWO_PASSWORD_SECRET_1" > "$HOME/references"
while [ "$1" != "--" ]; do shift; done
shift
TWO_PASSWORD_SECRET_0='first "secret"' TWO_PASSWORD_SECRET_1='second
secret' exec "$@"
`

describe("env resolve", () => {
  it("resolves all unique references in one 1Password invocation", async () => {
    const box = await sandbox({ op })
    try {
      const template = join(box.home, ".env.tpl")
      const output = join(box.home, ".env")
      await writeFile(
        template,
        [
          "# Development",
          "FIRST=op://Personal/First/credential",
          "SECOND=op://Work/Second/password",
          "FIRST_AGAIN=op://Personal/First/credential",
          "",
        ].join("\n"),
      )

      const { stdout, stderr } = await box.run(["env", "resolve", template, "--output", output])
      assert.strictEqual(stdout, "")
      assert.match(stderr, /Resolved 3 secret references/)
      assert.deepStrictEqual((await readFile(join(box.home, "op.log"), "utf8")).trim().split("\n"), ["run"])
      assert.deepStrictEqual((await readFile(join(box.home, "references"), "utf8")).trim().split("\n"), [
        "op://Personal/First/credential",
        "op://Work/Second/password",
      ])
      assert.strictEqual(
        await readFile(output, "utf8"),
        [
          "# Development",
          'FIRST="first \\"secret\\""',
          'SECOND="second\\nsecret"',
          'FIRST_AGAIN="first \\"secret\\""',
          "",
        ].join("\n"),
      )
    } finally {
      await box.close()
    }
  })

  it("forwards --account before -- for env resolve, run, env run, and read", async () => {
    const accountOp = `#!/bin/sh
printf '%s\\n' "$*" >> "$HOME/op.args"
case "$1" in
  read)
    printf 'secret-value'
    ;;
  run)
    while [ "$1" != "--" ]; do shift; done
    shift
    TWO_PASSWORD_SECRET_0='resolved' exec "$@"
    ;;
  *)
    exit 71
    ;;
esac
`
    const box = await sandbox({ op: accountOp })
    try {
      const template = join(box.home, ".env.tpl")
      const output = join(box.home, ".env")
      await writeFile(template, "FIRST=op://Personal/First/credential\n")

      const readRes = await box.run(["read", "--account", "my.1password.com", "op://Personal/First/credential"])
      assert.strictEqual(readRes.code, 0)
      assert.strictEqual(readRes.stdout, "secret-value")

      const runRes = await box.run([
        "run",
        "--account",
        "my.1password.com",
        "--env",
        "FIRST=op://Personal/First/credential",
        "--",
        "sh",
        "-c",
        "printf ok",
      ])
      assert.strictEqual(runRes.code, 0)
      assert.strictEqual(runRes.stdout, "ok")

      const envRunRes = await box.run([
        "env",
        "run",
        "--account",
        "my.1password.com",
        template,
        "--",
        "sh",
        "-c",
        "printf ok",
      ])
      assert.strictEqual(envRunRes.code, 0)
      assert.strictEqual(envRunRes.stdout, "ok")

      const resolveRes = await box.run([
        "env",
        "resolve",
        "--account",
        "my.1password.com",
        template,
        "--output",
        output,
      ])
      assert.strictEqual(resolveRes.code, 0)

      const logged = (await readFile(join(box.home, "op.args"), "utf8")).trim().split("\n")
      assert.strictEqual(logged[0], "read op://Personal/First/credential --account my.1password.com")
      assert.strictEqual(logged[1], "run --account my.1password.com -- sh -c printf ok")
      assert.strictEqual(logged[2], `run --env-file=${template} --account my.1password.com -- sh -c printf ok`)
      assert.include(logged[3], "run --no-masking --account my.1password.com -- ")
    } finally {
      await box.close()
    }
  })
})
