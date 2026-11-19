# Submission checklist

Team: Jackson's team. Sole member: Jackson Fulks, jlf0095@auburn.edu.

## Completed locally

- [x] Unpack the assigned `slikube.zip` and preserve original-source provenance.
- [x] List the team and sole member in `README.md`.
- [x] Fuzz 10 original Python methods; record and repair seven defect groups.
- [x] Instrument 10 original methods for forensics and save execution logs.
- [x] Prepare GitHub Actions with automatic fuzzing, tests, and artifact upload.
- [x] Write `SQA-REPO.md` with reproducible evidence and technical lessons.
- [x] Prepare the November 18 update email draft.

## External steps still pending

The user requested keeping the project local for now. No email, team-sheet edit, GitHub publication, or Canvas submission has been made.

- [ ] Send the update to **akond@auburn.edu**, copying **jza0145@auburn.edu**, by **November 18, 2026, 11:59 PM CST**. Use `PROJECT-UPDATE-2026-11-18.md` and accurately state that the repository is pending.
- [ ] Add Jackson Fulks and jlf0095@auburn.edu to the [class team spreadsheet](https://tigermailauburn-my.sharepoint.com/:x:/r/personal/azr0154_auburn_edu/Documents/TEACHING/Project-Teams-COMP5710-6710.xlsx?d=wc6ae045b76204f59937f4717def3ec93&csf=1&web=1&e=urd3fe), under Jackson's team.
- [ ] Review the implementation, findings, and report so you can explain them.
- [ ] Sign into GitHub and publish a **public** repository named `Jacksons-Team-FALL2026-SQA`.
- [ ] Observe a successful **SQA checks** run in GitHub Actions. Download its `sqa-evidence-...` artifact.
- [ ] Save a real screenshot of the hosted Actions run under `evidence/screenshots/github-actions.png`; record its run URL and commit in `SQA-REPO.md`. Local screenshots do not establish hosted CI execution.
- [ ] Update README/report with the real repository and hosted CI links; commit those evidence updates.
- [ ] Submit the repository URL in Canvas under **Semester Long Project** by **December 1, 2026, 11:59 PM CST**. As the sole member, Jackson makes the one team submission.

## Publication commands for a later session

Run from this project folder after authenticating and deciding to publish:

```powershell
gh auth login
git init -b main
git add .
git commit -m "Add reproducible fuzzing, forensics, and SQA CI"
gh repo create Jacksons-Team-FALL2026-SQA --public --source . --remote origin --push
gh run list --workflow python.build.yml
```

If this folder already has an initialized Git repository or commits, inspect `git status` and continue from that state. Configure Git author identity if prompted. Do not create a duplicate repository if one already exists.
