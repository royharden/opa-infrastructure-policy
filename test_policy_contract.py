"""Check the policy wrapper offline with a synthetic process adapter."""

import tempfile
import unittest
from pathlib import Path

import policy_contract as contract


PRIVATE_ENCRYPTED = b'{"kind":"service","public":false,"encrypted":true}'
PUBLIC_ENCRYPTED = b'{"kind":"service","public":true,"encrypted":true}'


class ContractAdapterTests(unittest.TestCase):
    def evaluate_with_adapter(self, document, adapter):
        with tempfile.TemporaryDirectory(dir=contract.BUILD_DIR) as temporary:
            temporary_root = Path(temporary)
            result = contract.evaluate(
                document,
                opa_path=Path(contract.__file__).resolve(),
                temp_root=temporary_root,
                process=adapter,
            )
            self.assertEqual(list(temporary_root.iterdir()), [])
            return result

    def test_fixed_policy_and_decision_output(self):
        for document, stdout, decision in (
            (PRIVATE_ENCRYPTED, b"true\n", contract.ALLOW),
            (PUBLIC_ENCRYPTED, b"false\n", contract.DENY),
        ):
            with self.subTest(decision=decision):
                calls = []

                def fake_process(argv, *, cwd, env, timeout_s):
                    calls.append(argv)
                    self.assertEqual(argv[1:5], ["eval", "--format", "raw", "--data"])
                    self.assertEqual(argv[6], "--input")
                    self.assertEqual(argv[8:], ["data.portfolio.allow"])
                    self.assertEqual(Path(argv[5]).parent, Path(cwd))
                    self.assertEqual(Path(argv[5]).read_text(encoding="utf-8"), contract.AUTHORED_POLICY)
                    self.assertEqual(Path(argv[7]).read_bytes(), document)
                    return contract.ProcessOutcome(0, stdout, b"")

                self.assertEqual(self.evaluate_with_adapter(document, fake_process), decision)
                self.assertEqual(len(calls), 1)

    def test_invalid_input_prevents_evaluation(self):
        def unexpected_process(*args, **kwargs):
            self.fail("The adapter ran for invalid input")

        for document in (
            b"{",
            b'{"kind":"service","public":0,"encrypted":true}',
            b'{"kind":"service","public":false,"encrypted":true,"extra":false}',
            b'{"kind":"service","public":false,"encrypted":true,"public":false}',
            b" " * 1025,
        ):
            with self.subTest(document=document[:80]):
                self.assertEqual(
                    self.evaluate_with_adapter(document, unexpected_process),
                    contract.INVALID_INPUT,
                )

    def test_evaluator_errors_fail_closed(self):
        for code, output in ((1, b"true\n"), (0, b"undefined\n"), (None, b"true\n")):
            with self.subTest(code=code, output=output):
                def fake_process(*_args, **_kwargs):
                    return contract.ProcessOutcome(code, output, b"synthetic stderr")

                self.assertEqual(
                    self.evaluate_with_adapter(PRIVATE_ENCRYPTED, fake_process),
                    contract.EVALUATION_ERROR,
                )


if __name__ == "__main__":
    unittest.main()
