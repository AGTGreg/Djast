.PHONY: dev clean

# Generate a test instance with default values in /tmp/djast-dev/MyProject.
# --vcs-ref=HEAD builds from the checked-out branch, uncommitted changes
# included. Without it Copier builds from the latest release tag.
dev: clean
	copier copy --vcs-ref=HEAD . /tmp/djast-dev/MyProject --defaults --trust
	@echo ""
	@echo "Test instance created at /tmp/djast-dev/MyProject"
	@echo "  cd /tmp/djast-dev/MyProject && docker compose up --build"

# Stop the test instance and delete its Docker volumes, then its folder.
# A regenerated dev.env has a new database password, while an old db_data
# volume keeps the old one, so the volumes must go with the folder.
# Keep -f: without it Compose selects by project label alone and also
# deletes the myproject_postgres_data and myproject_app_volume volumes.
clean:
	docker compose -f template/docker-compose.yaml -p myproject down -v --remove-orphans
	rm -rf /tmp/djast-dev
