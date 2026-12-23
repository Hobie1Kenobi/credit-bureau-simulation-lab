from app.database import SessionLocal, init_db
from app.seed import print_demo_credentials, seed_database


def main() -> None:
    init_db()
    db = SessionLocal()
    try:
        result = seed_database(db)
    finally:
        db.close()
    print("Seed complete:")
    for key, value in result.items():
        print(f"  {key}: {value}")
    print_demo_credentials()


if __name__ == "__main__":
    main()
