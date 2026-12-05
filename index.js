import express from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import jwt from "jsonwebtoken";
import "dotenv/config";
import { ObjectId } from "mongodb";
import { auth, client } from "./auth.js";
import { fromNodeHeaders } from "better-auth/node";

// =====================================
// INITIAL CONFIGURATION
// =====================================

const app = express();
const port = process.env.PORT || 5000;
const JWT_SECRET =
  process.env.JWT_SECRET ||
  process.env.BETTER_AUTH_SECRET ||
  "dev-fallback-secret-change-in-production";
const JWT_COOKIE_NAME = "studiospace_jwt";
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.MONGODB_URI) {
  throw new Error("MONGODB_URI is missing from environment variables");
}

const database = client.db("studiospace");
const studiosCollection = database.collection("studios");
const bookingsCollection = database.collection("bookings");
const wishlistCollection = database.collection("wishlist");
const reviewsCollection = database.collection("reviews");

// =====================================
// MIDDLEWARE
// =====================================

app.use(
  cors({
    origin: process.env.CLIENT_URL || "http://localhost:3000",
    credentials: true,
  }),
);
app.use(cookieParser());
app.use(express.json());

// Make sure MongoDB is connected before handling a request.
// connect() does nothing when we are already connected, and opens a
// fresh connection if an earlier attempt failed (e.g. a network blip).
app.use(async (req, res, next) => {
  try {
    await client.connect();
    next();
  } catch (error) {
    console.error("MongoDB connection failed:", error);
    res.status(503).json({
      success: false,
      message: "Database is not available right now. Please try again.",
    });
  }
});

// =====================================
// JWT & AUTHENTICATION MIDDLEWARE
// =====================================

function signAuthToken(user) {
  return jwt.sign(
    {
      sub: String(user.id),
      email: user.email,
      name: user.name || "",
    },
    JWT_SECRET,
    { expiresIn: "7d" },
  );
}

function setJwtCookie(res, token) {
  res.cookie(JWT_COOKIE_NAME, token, {
    httpOnly: true,
    secure: isProduction,
    // The client calls this API through the Next.js proxy (same site),
    // so "lax" works both locally and in production.
    sameSite: "lax",
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: "/",
  });
}

async function requireAuth(req, res, next) {
  try {
    // 1. Verify JWT from HTTPOnly cookie if present
    const token = req.cookies?.[JWT_COOKIE_NAME];
    if (token) {
      const decoded = jwt.verify(token, JWT_SECRET);
      if (decoded?.sub && decoded?.email) {
        req.user = {
          id: String(decoded.sub),
          email: String(decoded.email),
          name: typeof decoded.name === "string" ? decoded.name : "",
        };
        return next();
      }
    }

    // 2. Fallback to Better Auth session and issue JWT HTTPOnly cookie
    const session = await auth.api.getSession({
      headers: fromNodeHeaders(req.headers),
    });

    if (!session?.user) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized: You must be signed in to perform this action.",
      });
    }

    req.user = session.user;
    const freshToken = signAuthToken(session.user);
    setJwtCookie(res, freshToken);
    next();
  } catch (error) {
    console.error("Authentication error:", error);

    return res.status(401).json({
      success: false,
      message: "Unauthorized: Invalid or expired token.",
    });
  }
}

// =====================================
// VALIDATION & TIME SLOT HELPERS
// =====================================

function validateStudioPayload(body) {
  const {
    title,
    category,
    hourlyRate,
    securityDeposit,
    maxCapacity,
    location,
    imageUrl,
    amenities,
    overview,
    gallery,
  } = body || {};

  // Gallery is optional: a list of extra image URLs (max 6).
  const galleryList = Array.isArray(gallery) ? gallery : [];
  const validGallery = galleryList.every(
    (url) => typeof url === "string" && /^https?:\/\/\S+$/i.test(url.trim()),
  );
  if (!validGallery || galleryList.length > 6) {
    return { error: "Gallery must contain up to 6 valid image URLs." };
  }

  if (
    typeof title !== "string" ||
    title.trim().length < 3 ||
    title.trim().length > 80 ||
    typeof category !== "string" ||
    !category.trim() ||
    typeof location !== "string" ||
    location.trim().length < 3 ||
    typeof imageUrl !== "string" ||
    !/^https?:\/\/\S+$/i.test(imageUrl.trim()) ||
    typeof overview !== "string" ||
    overview.trim().length < 20 ||
    overview.length > 2000 ||
    !Array.isArray(amenities) ||
    amenities.length === 0 ||
    amenities.length > 20 ||
    !amenities.every(
      (item) => typeof item === "string" && item.trim().length > 0,
    ) ||
    hourlyRate === undefined ||
    maxCapacity === undefined
  ) {
    return { error: "Please provide valid studio information." };
  }

  const rate = Number(hourlyRate);
  const deposit =
    securityDeposit === undefined || securityDeposit === ""
      ? 0
      : Number(securityDeposit);
  const capacity = Number(maxCapacity);

  if (
    !Number.isFinite(rate) ||
    rate <= 0 ||
    !Number.isFinite(deposit) ||
    deposit < 0 ||
    !Number.isInteger(capacity) ||
    capacity < 1
  ) {
    return { error: "Invalid hourly rate, deposit, or capacity." };
  }

  return {
    data: {
      title: title.trim(),
      category: category.trim(),
      hourlyRate: rate,
      securityDeposit: deposit,
      maxCapacity: capacity,
      location: location.trim(),
      imageUrl: imageUrl.trim(),
      amenities: amenities.map((item) => item.trim()),
      overview: overview.trim(),
      gallery: galleryList.map((url) => url.trim()),
    },
  };
}

function parseTimeToMinutes(timeStr) {
  if (typeof timeStr !== "string") return null;
  const trimmed = timeStr.trim();

  const match24 = /^([01]?\d|2[0-3]|24):([0-5]\d)$/.exec(trimmed);
  if (match24) {
    const hours = Number(match24[1]);
    const minutes = Number(match24[2]);
    if (hours === 24 && minutes > 0) return null;
    return hours * 60 + minutes;
  }

  const match12 = /^(0?[1-9]|1[0-2]):([0-5]\d)\s*(AM|PM)$/i.exec(trimmed);
  if (match12) {
    let hours = Number(match12[1]);
    const minutes = Number(match12[2]);
    const period = match12[3].toUpperCase();

    if (period === "AM") {
      if (hours === 12) hours = 0;
    } else if (period === "PM") {
      if (hours !== 12) hours += 12;
    }

    return hours * 60 + minutes;
  }

  return null;
}

function normalizeDateKey(dateInput) {
  if (typeof dateInput !== "string" || !dateInput.trim()) return null;
  const trimmed = dateInput.trim();

  const isoMatch = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
  if (isoMatch) {
    const year = Number(isoMatch[1]);
    const month = Number(isoMatch[2]);
    const day = Number(isoMatch[3]);
    const check = new Date(Date.UTC(year, month - 1, day));
    if (
      check.getUTCFullYear() === year &&
      check.getUTCMonth() === month - 1 &&
      check.getUTCDate() === day
    ) {
      return trimmed;
    }
    return null;
  }

  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) return null;

  const year = parsed.getFullYear();
  const month = String(parsed.getMonth() + 1).padStart(2, "0");
  const day = String(parsed.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

// =====================================
// DATABASE CONNECTION
// =====================================

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log("MongoDB connected successfully!");
    return client;
  } catch (error) {
    console.error("MongoDB connection failed:", error);
    throw error;
  }
}

// =====================================
// AUTHENTICATION CHECK, JWT & HEALTH ROUTE
// =====================================

app.get("/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "StudioSpace backend healthy",
  });
});

// Clears the JWT cookie. Called by the client when the user logs out.
// (Not under /api/auth because those routes belong to Better Auth.)
app.post("/api/logout", (req, res) => {
  res.clearCookie(JWT_COOKIE_NAME, {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    path: "/",
  });
  return res.status(200).json({
    success: true,
    message: "Logged out and cleared auth cookie.",
  });
});

app.get("/api/auth-check", requireAuth, (req, res) => {
  return res.status(200).json({
    success: true,
    message: "Authentication successful!",
    user: {
      id: req.user.id,
      name: req.user.name,
      email: req.user.email,
    },
  });
});

// =====================================
// HOME ROUTE
// =====================================

app.get("/", (req, res) => {
  res.status(200).send("StudioSpace Server is running!");
});

// =====================================
// CREATE STUDIO
// POST /api/studios
// =====================================

app.post("/api/studios", requireAuth, async (req, res) => {
  try {
    const validated = validateStudioPayload(req.body);
    if (validated.error) {
      return res.status(400).json({
        success: false,
        message: validated.error,
      });
    }

    const newStudio = {
      ...validated.data,
      ownerId: req.user.id,
      ownerName: req.user.name,
      ownerEmail: req.user.email,
      rating: 0,
      reviewCount: 0,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await studiosCollection.insertOne(newStudio);

    return res.status(201).json({
      success: true,
      message: "Studio published successfully!",
      data: {
        _id: result.insertedId.toString(),
        ...newStudio,
      },
    });
  } catch (error) {
    console.error("Create studio error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to publish studio.",
    });
  }
});

// =====================================
// GET MY LISTINGS
// GET /api/studios/mine
// =====================================

app.get("/api/studios/mine", requireAuth, async (req, res) => {
  try {
    const studios = await studiosCollection
      .find({
        $or: [{ ownerId: req.user.id }, { ownerEmail: req.user.email }],
      })
      .sort({ createdAt: -1 })
      .toArray();

    return res.status(200).json({
      success: true,
      data: studios.map((studio) => ({
        ...studio,
        _id: studio._id.toString(),
      })),
    });
  } catch (error) {
    console.error("Get my listings error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch your listings.",
    });
  }
});

// =====================================
// GET ALL STUDIOS (WITH CATEGORY & SEARCH FILTER)
// GET /api/studios?category=...&search=...&limit=6
// =====================================

app.get("/api/studios", async (req, res) => {
  try {
    const { category, search } = req.query;
    const limit = Math.min(Math.max(Number(req.query.limit) || 0, 0), 100);

    const filter = {};

    if (
      typeof category === "string" &&
      category.trim() &&
      category.trim().toLowerCase() !== "all"
    ) {
      const escapedCategory = category
        .trim()
        .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      filter.category = { $regex: `^${escapedCategory}$`, $options: "i" };
    }

    if (typeof search === "string" && search.trim()) {
      const escapedSearch = search
        .trim()
        .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const searchRegex = { $regex: escapedSearch, $options: "i" };

      filter.$or = [
        { title: searchRegex },
        { location: searchRegex },
        { category: searchRegex },
      ];
    }

    let cursor = studiosCollection.find(filter).sort({ createdAt: -1 });

    if (limit > 0) {
      cursor = cursor.limit(limit);
    }

    const studios = await cursor.toArray();

    return res.status(200).json({
      success: true,
      data: studios.map((studio) => ({
        ...studio,
        _id: studio._id.toString(),
      })),
    });
  } catch (error) {
    console.error("Get studios error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch studios.",
    });
  }
});

// =====================================
// GET FEATURED STUDIOS
// GET /api/studios/featured
// GET /api/studios/featured?sort=newest
// =====================================

app.get("/api/studios/featured", async (req, res) => {
  try {
    const sortOption =
      req.query.sort === "newest"
        ? { createdAt: -1 }
        : { rating: -1, createdAt: -1 };

    const studios = await studiosCollection
      .find({})
      .sort(sortOption)
      .limit(6)
      .toArray();

    return res.status(200).json({
      success: true,
      data: studios.map((studio) => ({
        ...studio,
        _id: studio._id.toString(),
      })),
    });
  } catch (error) {
    console.error("Featured studios error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch featured studios.",
    });
  }
});

// =====================================
// GET SINGLE STUDIO
// GET /api/studios/:id
// =====================================

app.get("/api/studios/:id", async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid studio ID.",
      });
    }

    const studio = await studiosCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!studio) {
      return res.status(404).json({
        success: false,
        message: "Studio not found.",
      });
    }

    return res.status(200).json({
      success: true,
      data: {
        ...studio,
        _id: studio._id.toString(),
      },
    });
  } catch (error) {
    console.error("Get single studio error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch studio.",
    });
  }
});

// =====================================
// UPDATE STUDIO
// PATCH /api/studios/:id & PUT /api/studios/:id
// =====================================

async function handleUpdateStudio(req, res) {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid studio ID.",
      });
    }

    const existingStudio = await studiosCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!existingStudio) {
      return res.status(404).json({
        success: false,
        message: "Studio not found.",
      });
    }

    const isOwner =
      existingStudio.ownerId === req.user.id ||
      existingStudio.ownerEmail === req.user.email;

    if (!isOwner) {
      return res.status(403).json({
        success: false,
        message: "You are not authorized to edit this studio.",
      });
    }

    const validated = validateStudioPayload(req.body);
    if (validated.error) {
      return res.status(400).json({
        success: false,
        message: validated.error,
      });
    }

    const updatedFields = {
      ...validated.data,
      updatedAt: new Date(),
    };

    await studiosCollection.updateOne(
      { _id: existingStudio._id },
      { $set: updatedFields },
    );

    return res.status(200).json({
      success: true,
      message: "Studio updated successfully!",
      data: {
        ...existingStudio,
        ...updatedFields,
        _id: existingStudio._id.toString(),
      },
    });
  } catch (error) {
    console.error("Update studio error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to update studio.",
    });
  }
}

app.patch("/api/studios/:id", requireAuth, handleUpdateStudio);
app.put("/api/studios/:id", requireAuth, handleUpdateStudio);

// =====================================
// DELETE STUDIO
// DELETE /api/studios/:id
// =====================================

app.delete("/api/studios/:id", requireAuth, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid studio ID.",
      });
    }

    const existingStudio = await studiosCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!existingStudio) {
      return res.status(404).json({
        success: false,
        message: "Studio not found.",
      });
    }

    const isOwner =
      existingStudio.ownerId === req.user.id ||
      existingStudio.ownerEmail === req.user.email;

    if (!isOwner) {
      return res.status(403).json({
        success: false,
        message: "You are not authorized to delete this studio.",
      });
    }

    await studiosCollection.deleteOne({ _id: existingStudio._id });

    // Also remove everything that belongs to this studio.
    const studioId = existingStudio._id.toString();
    await bookingsCollection.deleteMany({ studioId });
    await reviewsCollection.deleteMany({ studioId });
    await wishlistCollection.deleteMany({ studioId });

    return res.status(200).json({
      success: true,
      message: "Studio deleted successfully!",
    });
  } catch (error) {
    console.error("Delete studio error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to delete studio.",
    });
  }
});

// =====================================
// CREATE BOOKING
// POST /api/bookings
// =====================================

app.post("/api/bookings", requireAuth, async (req, res) => {
  try {
    const studioIdRaw = req.body.studioId || req.body.studio?._id;
    const dateRaw = req.body.date || req.body.bookingDate;
    const startTimeRaw = req.body.startTime || req.body.start;
    const endTimeRaw = req.body.endTime || req.body.end;
    const noteRaw =
      typeof req.body.note === "string" ? req.body.note.trim() : "";

    if (!studioIdRaw || !ObjectId.isValid(String(studioIdRaw))) {
      return res.status(400).json({
        success: false,
        message: "Please select a valid studio.",
      });
    }

    const dateKey = normalizeDateKey(dateRaw);
    if (!dateKey) {
      return res.status(400).json({
        success: false,
        message: "Please choose a valid booking date.",
      });
    }

    // Don't allow dates in the past. We compare with yesterday (UTC)
    // so users in different time zones can still book "today".
    const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const yesterdayKey = yesterday.toISOString().slice(0, 10);
    if (dateKey < yesterdayKey) {
      return res.status(400).json({
        success: false,
        message: "You can't book a date in the past.",
      });
    }

    const startMinutes = parseTimeToMinutes(startTimeRaw);
    const endMinutes = parseTimeToMinutes(endTimeRaw);

    if (
      startMinutes === null ||
      endMinutes === null ||
      endMinutes <= startMinutes ||
      startMinutes < 6 * 60 ||
      endMinutes > 24 * 60
    ) {
      return res.status(400).json({
        success: false,
        message: "Select a valid start and end time between 06:00 and 24:00.",
      });
    }

    const studio = await studiosCollection.findOne({
      _id: new ObjectId(String(studioIdRaw)),
    });

    if (!studio) {
      return res.status(404).json({
        success: false,
        message: "Studio not found.",
      });
    }

    if (studio.ownerId === req.user.id || studio.ownerEmail === req.user.email) {
      return res.status(400).json({
        success: false,
        message: "You can't book your own studio.",
      });
    }

    const existingBookings = await bookingsCollection
      .find({
        studioId: studio._id.toString(),
        dateKey,
        status: { $in: ["Pending", "Confirmed"] },
      })
      .toArray();

    const confirmedConflict = existingBookings.find((booking) => {
      if (booking.status !== "Confirmed") return false;
      const existingStart = Number(booking.startMinutes);
      const existingEnd = Number(booking.endMinutes);
      if (!Number.isFinite(existingStart) || !Number.isFinite(existingEnd)) {
        return false;
      }
      return startMinutes < existingEnd && endMinutes > existingStart;
    });

    if (confirmedConflict) {
      return res.status(409).json({
        success: false,
        message:
          "This time slot is already confirmed for another reservation. Please select a different time.",
      });
    }

    const pendingConflict = existingBookings.find((booking) => {
      if (booking.status !== "Pending") return false;
      const existingStart = Number(booking.startMinutes);
      const existingEnd = Number(booking.endMinutes);
      if (!Number.isFinite(existingStart) || !Number.isFinite(existingEnd)) {
        return false;
      }
      return startMinutes < existingEnd && endMinutes > existingStart;
    });

    if (pendingConflict) {
      return res.status(409).json({
        success: false,
        message:
          "This time slot already has a pending booking request. Please choose another slot.",
      });
    }

    const durationHours = (endMinutes - startMinutes) / 60;
    const hourlyRate = Number(studio.hourlyRate) || 0;
    const totalAmount = Number((durationHours * hourlyRate).toFixed(2));

    const newBooking = {
      studioId: studio._id.toString(),
      studioTitle: studio.title,
      studioCategory: studio.category,
      studioLocation: studio.location,
      studioImage: studio.imageUrl,
      hourlyRate,
      securityDeposit: Number(studio.securityDeposit) || 0,
      ownerId: studio.ownerId || null,
      ownerName: studio.ownerName || "Studio Host",
      ownerEmail: studio.ownerEmail || "",
      userId: req.user.id,
      userName: req.user.name,
      userEmail: req.user.email,
      date: String(dateRaw).trim(),
      dateKey,
      startTime: String(startTimeRaw).trim(),
      endTime: String(endTimeRaw).trim(),
      startMinutes,
      endMinutes,
      durationHours,
      totalAmount,
      note: noteRaw,
      status: "Pending",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await bookingsCollection.insertOne(newBooking);

    return res.status(201).json({
      success: true,
      message: "Booking request submitted successfully!",
      data: {
        _id: result.insertedId.toString(),
        ...newBooking,
      },
    });
  } catch (error) {
    console.error("Create booking error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to create booking.",
    });
  }
});

// =====================================
// GET MY BOOKINGS
// GET /api/bookings/mine
// =====================================

app.get("/api/bookings/mine", requireAuth, async (req, res) => {
  try {
    const bookings = await bookingsCollection
      .find({
        $or: [{ userId: req.user.id }, { userEmail: req.user.email }],
      })
      .sort({ createdAt: -1 })
      .toArray();

    return res.status(200).json({
      success: true,
      data: bookings.map((booking) => ({
        ...booking,
        _id: booking._id.toString(),
      })),
    });
  } catch (error) {
    console.error("Get my bookings error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch bookings.",
    });
  }
});

// =====================================
// GET BOOKING REQUESTS FOR MY STUDIOS (HOST)
// GET /api/bookings/host
// =====================================

app.get("/api/bookings/host", requireAuth, async (req, res) => {
  try {
    // Only include bookings for studios the user still owns.
    const myStudios = await studiosCollection
      .find({
        $or: [{ ownerId: req.user.id }, { ownerEmail: req.user.email }],
      })
      .project({ _id: 1 })
      .toArray();
    const myStudioIds = myStudios.map((studio) => studio._id.toString());

    const bookings = await bookingsCollection
      .find({ studioId: { $in: myStudioIds } })
      .sort({ createdAt: -1 })
      .toArray();

    return res.status(200).json({
      success: true,
      data: bookings.map((booking) => ({
        ...booking,
        _id: booking._id.toString(),
      })),
    });
  } catch (error) {
    console.error("Get host bookings error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch booking requests.",
    });
  }
});

// =====================================
// CONFIRM BOOKING (HOST ONLY)
// PATCH /api/bookings/:id/confirm
// =====================================

app.patch("/api/bookings/:id/confirm", requireAuth, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid booking ID.",
      });
    }

    const booking = await bookingsCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!booking) {
      return res.status(404).json({
        success: false,
        message: "Booking not found.",
      });
    }

    const isHost =
      booking.ownerId === req.user.id || booking.ownerEmail === req.user.email;

    if (!isHost) {
      return res.status(403).json({
        success: false,
        message: "Only the studio host can confirm this booking.",
      });
    }

    if (booking.status !== "Pending") {
      return res.status(400).json({
        success: false,
        message: `Cannot confirm a booking with status "${booking.status}".`,
      });
    }

    // Make sure no other confirmed booking overlaps this time slot.
    const overlap = await bookingsCollection.findOne({
      _id: { $ne: booking._id },
      studioId: booking.studioId,
      dateKey: booking.dateKey,
      status: "Confirmed",
      startMinutes: { $lt: booking.endMinutes },
      endMinutes: { $gt: booking.startMinutes },
    });

    if (overlap) {
      return res.status(409).json({
        success: false,
        message: "Another confirmed booking already uses this time slot.",
      });
    }

    await bookingsCollection.updateOne(
      { _id: booking._id },
      { $set: { status: "Confirmed", updatedAt: new Date() } },
    );

    return res.status(200).json({
      success: true,
      message: "Booking confirmed.",
    });
  } catch (error) {
    console.error("Confirm booking error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to confirm booking.",
    });
  }
});

// =====================================
// CANCEL PENDING BOOKING
// PATCH /api/bookings/:id/cancel & PATCH /api/bookings/:id
// =====================================

async function handleCancelBooking(req, res) {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid booking ID.",
      });
    }

    const booking = await bookingsCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!booking) {
      return res.status(404).json({
        success: false,
        message: "Booking not found.",
      });
    }

    const isOwnerOfBooking =
      booking.userId === req.user.id || booking.userEmail === req.user.email;

    if (!isOwnerOfBooking) {
      return res.status(403).json({
        success: false,
        message: "You are not authorized to cancel this booking.",
      });
    }

    if (booking.status !== "Pending") {
      return res.status(400).json({
        success: false,
        message: `Cannot cancel a booking with status "${booking.status}".`,
      });
    }

    await bookingsCollection.updateOne(
      { _id: booking._id },
      {
        $set: {
          status: "Cancelled",
          updatedAt: new Date(),
        },
      },
    );

    return res.status(200).json({
      success: true,
      message: "Booking cancelled successfully.",
      data: {
        ...booking,
        _id: booking._id.toString(),
        status: "Cancelled",
      },
    });
  } catch (error) {
    console.error("Cancel booking error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to cancel booking.",
    });
  }
}

app.patch("/api/bookings/:id/cancel", requireAuth, handleCancelBooking);
app.patch("/api/bookings/:id", requireAuth, async (req, res) => {
  if (req.body?.status && req.body.status !== "Cancelled") {
    return res.status(400).json({
      success: false,
      message: "Only cancelling a pending booking is supported.",
    });
  }
  return handleCancelBooking(req, res);
});

// =====================================
// REVIEWS
// =====================================

// Recalculate a studio's average rating and review count.
async function updateStudioRating(studioId) {
  const result = await reviewsCollection
    .aggregate([
      { $match: { studioId } },
      {
        $group: {
          _id: "$studioId",
          average: { $avg: "$rating" },
          count: { $sum: 1 },
        },
      },
    ])
    .toArray();

  const average = result[0] ? Number(result[0].average.toFixed(1)) : 0;
  const count = result[0] ? result[0].count : 0;

  await studiosCollection.updateOne(
    { _id: new ObjectId(studioId) },
    { $set: { rating: average, reviewCount: count } },
  );
}

// GET /api/reviews/:studioId
app.get("/api/reviews/:studioId", async (req, res) => {
  try {
    const reviews = await reviewsCollection
      .find({ studioId: req.params.studioId })
      .sort({ createdAt: -1 })
      .toArray();

    return res.status(200).json({
      success: true,
      data: reviews.map((review) => ({
        ...review,
        _id: review._id.toString(),
      })),
    });
  } catch (error) {
    console.error("Get reviews error:", error);
    return res.status(500).json({
      success: false,
      message: "Failed to load reviews.",
    });
  }
});

// POST /api/reviews
app.post("/api/reviews", requireAuth, async (req, res) => {
  try {
    const { studioId, comment } = req.body || {};
    const rating = Number(req.body?.rating);

    if (!studioId || !ObjectId.isValid(String(studioId))) {
      return res.status(400).json({
        success: false,
        message: "Please select a valid studio.",
      });
    }

    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({
        success: false,
        message: "Rating must be between 1 and 5.",
      });
    }

    if (typeof comment !== "string" || comment.trim().length < 10) {
      return res.status(400).json({
        success: false,
        message: "Your review must be at least 10 characters.",
      });
    }

    const studio = await studiosCollection.findOne({
      _id: new ObjectId(String(studioId)),
    });

    if (!studio) {
      return res.status(404).json({
        success: false,
        message: "Studio not found.",
      });
    }

    if (studio.ownerId === req.user.id || studio.ownerEmail === req.user.email) {
      return res.status(400).json({
        success: false,
        message: "You can't review your own studio.",
      });
    }

    const alreadyReviewed = await reviewsCollection.findOne({
      studioId: String(studioId),
      userId: req.user.id,
    });

    if (alreadyReviewed) {
      return res.status(409).json({
        success: false,
        message: "You have already reviewed this studio.",
      });
    }

    const newReview = {
      studioId: String(studioId),
      userId: req.user.id,
      userName: req.user.name || "Anonymous",
      userEmail: req.user.email,
      rating,
      comment: comment.trim().slice(0, 1000),
      createdAt: new Date(),
    };

    const result = await reviewsCollection.insertOne(newReview);
    await updateStudioRating(String(studioId));

    return res.status(201).json({
      success: true,
      message: "Review posted.",
      data: { _id: result.insertedId.toString(), ...newReview },
    });
  } catch (error) {
    console.error("Create review error:", error);
    return res.status(500).json({
      success: false,
      message: "Failed to post review.",
    });
  }
});

// DELETE /api/reviews/:id
app.delete("/api/reviews/:id", requireAuth, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid review ID.",
      });
    }

    const review = await reviewsCollection.findOne({ _id: new ObjectId(id) });

    if (!review) {
      return res.status(404).json({
        success: false,
        message: "Review not found.",
      });
    }

    if (review.userId !== req.user.id && review.userEmail !== req.user.email) {
      return res.status(403).json({
        success: false,
        message: "You can only delete your own review.",
      });
    }

    await reviewsCollection.deleteOne({ _id: review._id });
    await updateStudioRating(review.studioId);

    return res.status(200).json({
      success: true,
      message: "Review deleted.",
    });
  } catch (error) {
    console.error("Delete review error:", error);
    return res.status(500).json({
      success: false,
      message: "Failed to delete review.",
    });
  }
});

// =====================================
// WISHLIST ROUTES (PROTECTED)
// =====================================

app.get("/api/wishlist", requireAuth, async (req, res) => {
  try {
    const items = await wishlistCollection
      .find({
        $or: [{ userId: req.user.id }, { userEmail: req.user.email }],
      })
      .sort({ createdAt: -1 })
      .toArray();

    return res.status(200).json({
      success: true,
      data: items.map((item) => ({
        ...item,
        _id: item._id.toString(),
      })),
    });
  } catch (error) {
    console.error("Get wishlist error:", error);
    return res.status(500).json({
      success: false,
      message: "Failed to load wishlist.",
    });
  }
});

app.post("/api/wishlist/toggle", requireAuth, async (req, res) => {
  try {
    const studioId = String(req.body?.studioId || "").trim();

    if (!studioId) {
      return res.status(400).json({
        success: false,
        message: "Studio ID is required.",
      });
    }

    const studio = ObjectId.isValid(studioId)
      ? await studiosCollection.findOne({ _id: new ObjectId(studioId) })
      : await studiosCollection.findOne({ id: studioId });

    if (!studio) {
      return res.status(404).json({
        success: false,
        message: "Studio not found.",
      });
    }

    const canonicalStudioId = studio._id ? studio._id.toString() : studioId;

    const existing = await wishlistCollection.findOne({
      studioId: { $in: [canonicalStudioId, studioId] },
      $or: [{ userId: req.user.id }, { userEmail: req.user.email }],
    });

    if (existing) {
      await wishlistCollection.deleteOne({ _id: existing._id });
      return res.status(200).json({
        success: true,
        saved: false,
        studioId: canonicalStudioId,
        message: "Removed from wishlist",
      });
    }

    const doc = {
      studioId: canonicalStudioId,
      userId: req.user.id,
      userEmail: req.user.email,
      studioTitle: studio.title,
      studioImage: studio.imageUrl,
      hourlyRate: studio.hourlyRate,
      location: studio.location,
      category: studio.category,
      createdAt: new Date(),
    };

    await wishlistCollection.insertOne(doc);

    return res.status(201).json({
      success: true,
      saved: true,
      studioId: canonicalStudioId,
      message: "Saved to wishlist",
    });
  } catch (error) {
    console.error("Toggle wishlist error:", error);
    return res.status(500).json({
      success: false,
      message: "Could not update wishlist.",
    });
  }
});

// =====================================
// START SERVER
// =====================================

connectToMongoDB().catch(() => {
  // The error is already logged. The middleware above reconnects on the next request.
});

// On Vercel the app is exported and run as a serverless function,
// so we only call app.listen() when running locally.
if (!process.env.VERCEL) {
  app.listen(port, () => {
    console.log(`StudioSpace Server running on port ${port}`);
    console.log(`API: http://localhost:${port}/api/studios`);
  });
}

export default app;
