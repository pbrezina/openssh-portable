.PHONY: srpm
srpm:
	dnf -y install packit git-core rpm-build
	bash .copr/make-srpm.sh "$(outdir)"
