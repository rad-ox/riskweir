PYTHON ?= python3
PREFIX_BIN ?= $(HOME)/.local/bin
COPILOT_SKILLS ?= $(HOME)/.copilot/skills
AGENTS_SKILLS ?= $(HOME)/.agents/skills

.DEFAULT_GOAL := ci
.PHONY: test mc examples-check skill-check svg-check demo install-check export-check check-no-keys install uninstall ci
.NOTPARALLEL:

test:
	TMPDIR="$(CURDIR)" PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B -m unittest discover -s evals -p 'test_*.py' -v

mc:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B evals/monte_carlo_validation.py

skill-check:
	@skill_dir="."; if [ -f "skills/riskweir/SKILL.md" ]; then skill_dir="skills/riskweir"; fi; \
	$(PYTHON) -B scripts/validate_skill.py --skill-dir "$$skill_dir" --json

svg-check:
	$(PYTHON) -B scripts/check_svg.py

demo:
	$(PYTHON) -B scripts/riskweir_demo.py

install-check:
	sh -n install.sh && sh install.sh --dry-run

export-check:
	@if [ -f scripts/export_public.py ]; then \
		$(PYTHON) -B scripts/export_public.py --check; \
	else \
		echo "No exporter in public tree; skipping export-check."; \
	fi

install:
	@for link in "$(PREFIX_BIN)/riskweir" "$(COPILOT_SKILLS)/riskweir" "$(AGENTS_SKILLS)/riskweir"; do \
		if [ -e "$$link" ] && [ ! -L "$$link" ]; then \
			printf 'Refusing to replace %s (not a symlink)\n' "$$link" >&2; exit 1; \
		fi; \
	done
	mkdir -p "$(PREFIX_BIN)" "$(COPILOT_SKILLS)" "$(AGENTS_SKILLS)"
	ln -sfn "$(CURDIR)/scripts/riskweir" "$(PREFIX_BIN)/riskweir"
	@skill_src="$(CURDIR)"; \
	if [ -f "$(CURDIR)/skills/riskweir/SKILL.md" ]; then skill_src="$(CURDIR)/skills/riskweir"; fi; \
	ln -sfn "$$skill_src" "$(COPILOT_SKILLS)/riskweir"; \
	ln -sfn "$$skill_src" "$(AGENTS_SKILLS)/riskweir"
	@printf 'Installed Riskweir CLI and skill links from %s\n' "$(CURDIR)"

uninstall:
	@for link in "$(PREFIX_BIN)/riskweir" "$(COPILOT_SKILLS)/riskweir" "$(AGENTS_SKILLS)/riskweir"; do \
		if [ -L "$$link" ]; then rm -f -- "$$link" || exit $$?; fi; \
	done

examples-check:
	@rc=0; $(PYTHON) -B scripts/riskweir.py evaluate \
		--policy examples/standalone-alpha/eval-policy.json \
		--ledger examples/standalone-alpha/runs-soglia-superata.jsonl \
		--checkpoint examples/standalone-alpha/checkpoint-soglia-superata.json \
		--require-checkpoint \
		--format brief || rc=$$?; \
	test "$$rc" -eq 0
	@rc=0; $(PYTHON) -B scripts/riskweir.py evaluate \
		--policy examples/standalone-alpha/eval-policy.json \
		--ledger examples/standalone-alpha/runs-prosegui.jsonl \
		--checkpoint examples/standalone-alpha/checkpoint-prosegui.json \
		--require-checkpoint \
		--format brief || rc=$$?; \
	test "$$rc" -eq 1
	@rc=0; $(PYTHON) -B scripts/riskweir.py evaluate \
		--policy examples/standalone-alpha/eval-policy.json \
		--ledger examples/standalone-alpha/runs-incomparabile-prompt-drift.jsonl \
		--format brief || rc=$$?; \
	test "$$rc" -eq 2

check-no-keys:
	@$(PYTHON) -B -c 'import os, re, stat; from pathlib import Path; m = re.compile(rb"BEGIN[ \t]+[^\r\n]*PRIVATE KEY"); hits = [str(Path(d)/n) for d, ds, ns in os.walk(".") for n in ns if ".git" not in d and stat.S_ISREG((Path(d)/n).lstat().st_mode) and any(m.search(l) for l in (Path(d)/n).open("rb"))]; print("\n".join(hits)) if hits else None; raise SystemExit(1 if hits else 0)'

ci: check-no-keys svg-check skill-check demo install-check export-check test examples-check mc
