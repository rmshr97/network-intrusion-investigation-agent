"""Synthetic Stage 09 fixtures. Never start a process, contact a server or open weights."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from detector.preprocessing import CLASSES
from local_llm import adapter as a, config as cfg, __main__ as cli


def detector():
    return dict(model_id=cfg.RF,freeze_id=cfg.FREEZE,preliminary_class="benign",
                class_scores=dict(zip(CLASSES,[.4,.25,.2,.1,.05],strict=True)),
                raw_attack_score=.6,calibrated_attack_score=.97,tree_disagreement=0.)


def action(name="inspect", **args):
    return dict(action=name, arguments=args, reason="Check conflicting evidence")


def reply(obj):
    msg = dict(role="assistant",content=json.dumps(obj))
    return dict(model=cfg.ALIAS,choices=[dict(message=msg,finish_reason="stop")],
                usage=dict(prompt_tokens=85,completion_tokens=22,total_tokens=107))


class AdapterTests(unittest.TestCase):
    def test_projection_keeps_scores_separate_and_supports_conflict(self):
        obs, det = "OBS-"+"a"*24,"DET-"+"b"*24
        raw = detector()
        raw.update(target="private",group_id="private",correct="private",path="private")
        for d in (0.,.8):
            raw["tree_disagreement"] = d
            view = a.evidence_view(observations={"duration":None,"src_pkts":0},
                   detector=raw,notes={obs:"Few packets",det:"Possible high volume"},
                   conflicts=[(obs,det)],missing=["dst_bytes"])
            self.assertEqual(view["detector"]["raw_five_way"]["winner"],"benign")
            self.assertEqual(view["detector"]["same_rf_binary"]["supplementary_sigmoid"],.97)
            self.assertEqual(view["missing"],["dst_bytes","duration"])
            self.assertEqual(view["observations"]["src_pkts"],0)
            self.assertEqual(view["conflicts"],[(obs,det)])
            self.assertNotIn("private",a.encode(view))
            self.assertNotIn("action",view)

    def test_bad_evidence_never_calls_transport(self):
        with patch.object(a,"request") as send:
            for state in (dict(observations={"attack_type":1}),dict(observations={"duration":float("nan")}),
                          dict(observations={"duration":0},missing=["duration"]),
                          dict(observations={},conflicts=[("a","b")]),
                          dict(observations={},detector=dict(detector(),freeze_id="other")),
                          dict(observations={},detector=dict(detector(),preliminary_class="probe")),
                          dict(observations={},detector=dict(detector(),calibrated_attack_score=True))):
                with self.assertRaises(ValueError):
                    a.Adapter().propose(**state)
            send.assert_not_called()

    def test_action_grammar(self):
        for obj in [action("detect"),action("explain"),action("finish"),action("insufficient"),
                    action("retrieve",query="fixture",limit=2),action(fields=["proto"],detail="summary")]:
            self.assertEqual(a.parse_action(a.encode(obj)),obj)
        for obj in (action("retrieve",query="ok",limit=True),action("explain",target="probe"),
                    action("detect",tree_disagreement=.8),action("shell"),action(fields=["uid"],detail="full"),
                    action(fields=["proto","proto"],detail="full"),dict(action("finish"),target="hidden")):
            with self.assertRaises(ValueError):
                a.parse_action(a.encode(obj))
        for invalid in ('{"action":1,"action":2}',"null","NaN","text {}","{} {}"):
            with self.assertRaises(ValueError):
                a.parse_action(invalid)

    def test_usage_on_errors_timeout_and_success(self):
        adapter = a.Adapter()
        ok = reply(action("detect"))
        bad = reply(action("unsupported"))
        incomplete = reply(action("finish"))
        incomplete["choices"][0]["finish_reason"] = "length"
        with patch.object(a,"request",side_effect=[ok,bad,incomplete,TimeoutError()]) as send:
            self.assertEqual(adapter.propose(observations={})["proposal"],action("detect"))
            for exc in (ValueError,ValueError,TimeoutError):
                with self.assertRaises(exc):
                    adapter.propose(observations={})
            self.assertEqual(send.call_count,4)
            path, data, seconds = send.call_args.args
            self.assertEqual((path,seconds),("/v1/chat/completions",120))
            self.assertEqual(data["model"],cfg.ALIAS)
            self.assertEqual(data["response_format"]["schema"],a.SCHEMA)
            for k,v in cfg.GENERATION.items():
                self.assertEqual(data[k],v)
        self.assertEqual((adapter.calls,adapter.failures,adapter.unmetered),(4,3,1))
        self.assertEqual((adapter.prompt_tokens,adapter.completion_tokens),(255,66))

    def test_http_is_loopback_only_and_does_not_follow_redirects(self):
        with patch.object(a.http.client,"HTTPConnection") as conn:
            http = conn.return_value
            response = http.getresponse.return_value
            response.status = 302
            with self.assertRaises(RuntimeError):
                a.request("/health",timeout=5)
            conn.assert_called_once_with("127.0.0.1",18089,timeout=5)
            http.close.assert_called_once()
            with self.assertRaises(ValueError):
                a.request("https://example.org/")
            response.status = 200
            response.isclosed.side_effect = [False,True]
            response.read1.return_value = b'{"status":"ok"}'
            self.assertEqual(a.request("/health"),{"status":"ok"})

    def test_readiness_needs_matching_slot_path_build_and_alias(self):
        models = dict(data=[dict(id=cfg.ALIAS)])
        props = dict(total_slots=1,default_generation_settings=dict(n_ctx=4096),
                     build_info=cfg.BUILD+"-fixture",chat_template="fixture",model_path=str(cfg.HOME/cfg.WEIGHT))
        with patch.object(cli,"request",side_effect=[dict(status="ok"),models,props]) as check:
            self.assertEqual(cli.readiness()["health"],"ok")
            self.assertEqual([c.args[0] for c in check.call_args_list],["/health","/v1/models","/props"])
        for bad in (dict(props,total_slots=2),dict(props,build_info="b000"),dict(props,model_path="another")):
            with patch.object(cli,"request",side_effect=[dict(status="ok"),models,bad]):
                with self.assertRaises(ValueError):
                    cli.readiness()
        with patch.object(cli,"request",side_effect=[dict(status="ok"),dict(data=[dict(id="other")])]):
            with self.assertRaises(ValueError):
                cli.readiness()

    def test_existing_verified_files_reused_and_tampering_rejected(self):
        with TemporaryDirectory() as tmp, patch.object(cfg,"HOME",Path(tmp)), patch.object(cli.subprocess,"run") as run:
            archive = Path(tmp)/cfg.ARCHIVE
            with ZipFile(archive,"w") as z:
                z.writestr("fixture/llama-server.exe",b"not executable")
                z.writestr("fixture/helper.dll",b"fixture")
            with patch.object(cfg,"ARCHIVE_SHA",cli.digest(archive)):
                exe = cli.backend(True)
                self.assertEqual(cli.backend(True),exe)
                exe.write_bytes(b"modified")
                with self.assertRaises(ValueError):
                    cli.backend()
                archive.write_bytes(b"modified")
                with self.assertRaises(ValueError):
                    cli.backend(True)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
