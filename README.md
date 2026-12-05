# StudioSpace Server

Express + MongoDB REST API for **StudioSpace**, a peer-to-peer marketplace for creative studios.

## Tech Stack

- Express.js 5 (JavaScript, ES modules)
- MongoDB (official driver)
- Better Auth (MongoDB adapter) to read the user's session
- JSON Web Token stored in an HTTPOnly cookie (`studiospace_jwt`)

## How authentication works

1. The user signs in on the Next.js client (Better Auth, email/password or Google).
2. The client calls this API through its `/api/*` proxy, so the session cookie is sent along.
3. The `requireAuth` middleware checks the `studiospace_jwt` cookie. If it's missing, it reads the Better Auth session and issues a new JWT cookie.
4. Protected routes return **401 Unauthorized** when there is no valid session.

## API Routes

| Method | Route | Auth | Description |
|---|---|---|---|
| GET | `/health` | – | Health check |
| GET | `/api/studios?category=&search=&limit=` | – | List / filter studios |
| GET | `/api/studios/featured` | – | Top 6 studios by rating (`.limit(6)`) |
| GET | `/api/studios/mine` | ✔ | Studios owned by the logged-in user |
| GET | `/api/studios/:id` | – | Studio details |
| POST | `/api/studios` | ✔ | Create a studio |
| PUT / PATCH | `/api/studios/:id` | ✔ owner | Update a studio |
| DELETE | `/api/studios/:id` | ✔ owner | Delete a studio (and its bookings, reviews, wishlist entries) |
| POST | `/api/bookings` | ✔ | Create a booking (status `Pending`, blocks overlapping slots) |
| GET | `/api/bookings/mine` | ✔ | My bookings |
| GET | `/api/bookings/host` | ✔ | Booking requests for my studios |
| PATCH | `/api/bookings/:id/confirm` | ✔ host | Confirm a pending booking |
| PATCH | `/api/bookings/:id/cancel` | ✔ booker | Cancel a pending booking |
| GET | `/api/reviews/:studioId` | – | Reviews for a studio |
| POST | `/api/reviews` | ✔ | Add a review (updates the studio rating with `$avg`) |
| DELETE | `/api/reviews/:id` | ✔ author | Delete my review |
| GET | `/api/wishlist` | ✔ | My saved studios |
| POST | `/api/wishlist/toggle` | ✔ | Save / unsave a studio |
| POST | `/api/logout` | – | Clear the JWT cookie |

## Local Setup

```bash
git clone <this-repo-url> studiospace-server
cd studiospace-server
npm install
```

Create a `.env` file:

```env
PORT=5000
CLIENT_URL=http://localhost:3000
MONGODB_URI=your-mongodb-connection-string
JWT_SECRET=any-long-random-string
BETTER_AUTH_SECRET=same-secret-as-the-client
BETTER_AUTH_URL=http://localhost:3000
GOOGLE_CLIENT_ID=your-google-client-id
GOOGLE_CLIENT_SECRET=your-google-client-secret
```

Run the server:

```bash
npm run dev
```

The API runs on `http://localhost:5000`.

## Deployment

The server is deployed on Vercel (`vercel.json` runs `index.js` as a serverless function).
