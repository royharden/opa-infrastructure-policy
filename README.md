# OPA Infrastructure Policy

This local Python runner evaluates one synthetic infrastructure rule with Open Policy Agent. It allows a service only when the service is private and encrypted. Input is limited to a JSON object with exactly three fields. The runner writes a fixed Rego policy and the input to a temporary directory and passes both to the OPA CLI.

## Run the example

Use Python 3 and the Linux amd64 build of OPA v1.22.0 from the official release. Verify the executable against the SHA-256 digest in `release_metadata.json`. Use an isolated Linux environment with networking disabled and a working directory you control.

Set `OPA_BIN` to the absolute path of the verified executable. Create a private temporary directory inside this project and set `POLICY_TEMP_ROOT` to its absolute path. The runner requires regular paths without symbolic links.

```sh
mkdir -p -m 700 tmp
export POLICY_TEMP_ROOT="$PWD/tmp"
printf '%s' '{"kind":"service","public":false,"encrypted":true}' | python3 policy_contract.py
```

This example produces `{"decision":"allow"}`. Setting `public` to true or `encrypted` to false produces `{"decision":"deny"}`. Invalid input and evaluator failures produce fixed error objects. The example models a single synthetic rule.

## Offline checks

Run `python -B -m unittest -v test_policy_contract` to check the Python wrapper with a synthetic process adapter. These checks do not invoke the OPA binary.

## Dependency

Open Policy Agent is an external dependency. Its [v1.22.0 release](https://github.com/open-policy-agent/opa/releases/tag/v1.22.0) maps to [source commit d4c8d0c](https://github.com/open-policy-agent/opa/commit/d4c8d0c8812290c3e3715ca4cf958f75283f6ec4). The [Apache-2.0 license](https://github.com/open-policy-agent/opa/blob/d4c8d0c8812290c3e3715ca4cf958f75283f6ec4/LICENSE) applies to OPA. Obtain the executable directly from the official release.
