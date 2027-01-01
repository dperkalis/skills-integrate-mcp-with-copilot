# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Sign up for activities

## Getting Started

1. Install the dependencies:

   ```
   pip install -r requirements.txt
   ```

2. Create a teacher account. The password is entered interactively and stored
   as a salted PBKDF2 hash in a local JSON file:

   ```
   python src/create_teacher.py teacher
   ```

   The generated `src/teachers.json` is ignored by Git. Keep this file private.

3. Run the application:

   ```
   uvicorn src.app:app --reload
   ```

4. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                       |
| ------ | ----------------------------------------------------------------- | ----------------------------------------------------------------- |
| GET    | `/activities`                                                     | Public activity list and participant rosters                      |
| GET    | `/auth/me`                                                        | Check whether the current browser is signed in as a teacher       |
| POST   | `/auth/login`                                                     | Sign in with a teacher username and password                      |
| POST   | `/auth/logout`                                                    | Sign out the current teacher                                      |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Teacher-only activity registration                                |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Teacher-only removal from an activity                          |

Students can view activities and participants without signing in. Only
authenticated teachers can register or unregister students. Teacher passwords
are stored as salted hashes; teacher sessions use an HttpOnly, SameSite cookie.
Set `COOKIE_SECURE=true` when serving the application over HTTPS.

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
