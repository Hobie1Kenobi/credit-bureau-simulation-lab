terraform {
  required_version = ">= 1.5.0"

  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.0"
    }
  }
}

provider "docker" {}

resource "docker_network" "lab" {
  name = "${var.lab_name}-net"
}

resource "docker_volume" "pgdata" {
  name = "${var.lab_name}-pgdata"
}

resource "docker_image" "postgres" {
  name         = "postgres:16-alpine"
  keep_locally = true
}

resource "docker_image" "api" {
  name = "${var.lab_name}-api:local"

  build {
    context    = "${path.module}/../api"
    dockerfile = "Dockerfile"
  }
}

resource "docker_image" "portal" {
  name = "${var.lab_name}-portal:local"

  build {
    context    = "${path.module}/../portal"
    dockerfile = "Dockerfile"
  }
}

resource "docker_container" "db" {
  name  = "${var.lab_name}-db"
  image = docker_image.postgres.image_id

  env = [
    "POSTGRES_USER=${var.postgres_user}",
    "POSTGRES_PASSWORD=${var.postgres_password}",
    "POSTGRES_DB=${var.postgres_db}",
  ]

  ports {
    internal = 5432
    external = var.db_port
    ip       = var.bind_address
  }

  volumes {
    volume_name    = docker_volume.pgdata.name
    container_path = "/var/lib/postgresql/data"
  }

  networks_advanced {
    name = docker_network.lab.name
  }

  healthcheck {
    test     = ["CMD-SHELL", "pg_isready -U ${var.postgres_user} -d ${var.postgres_db}"]
    interval = "5s"
    timeout  = "5s"
    retries  = 12
  }
}

resource "docker_container" "api" {
  name  = "${var.lab_name}-api"
  image = docker_image.api.image_id

  env = [
    "LAB_MODE=${var.lab_mode}",
    "DATABASE_URL=postgresql+psycopg2://${var.postgres_user}:${var.postgres_password}@${docker_container.db.name}:5432/${var.postgres_db}",
    "JWT_SECRET=${var.jwt_secret}",
    "SEED_CONSUMER_COUNT=${var.seed_consumer_count}",
  ]

  ports {
    internal = 8000
    external = var.api_port
    ip       = var.bind_address
  }

  networks_advanced {
    name    = docker_network.lab.name
    aliases = ["api"]
  }

  depends_on = [docker_container.db]
}

resource "docker_container" "portal" {
  name  = "${var.lab_name}-portal"
  image = docker_image.portal.image_id

  env = [
    "LAB_MODE=${var.lab_mode}",
  ]

  ports {
    internal = 8080
    external = var.portal_port
    ip       = var.bind_address
  }

  networks_advanced {
    name    = docker_network.lab.name
    aliases = ["portal"]
  }

  depends_on = [docker_container.api]
}
