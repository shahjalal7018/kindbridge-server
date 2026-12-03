
const express = require("express");
const cors = require("cors");
const dns = require("dns");
const bcrypt = require("bcryptjs");
const { MongoClient, ObjectId } = require("mongodb");
const jwt = require("jsonwebtoken");
require("dotenv").config();

dns.setServers(["192.168.0.1"]);

const app = express();

app.use(cors({
  origin: "http://localhost:3000",
  credentials: true
}));

app.use(express.json());

const client = new MongoClient(process.env.MONGODB_URI);

let eventsCollection;
let joinedCollection;

let usersCollection;

// JWT Authentication
const verifyToken = (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Unauthorized access" });
  }

  try {
    const token = authHeader.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
};

// Login API
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password are required",
      });
    }

    const user = await usersCollection.findOne({ email });

    if (!user) {
      return res.status(401).json({
        message: "Invalid email or password",
      });
    }

    const isPasswordCorrect = await bcrypt.compare(
      password,
      user.password
    );

    if (!isPasswordCorrect) {
      return res.status(401).json({
        message: "Invalid email or password",
      });
    }

    const token = jwt.sign(
      { email: user.email, name: user.name },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      message: "Login successful",
      token,
      user: {
        name: user.name,
        email: user.email,
        photoURL: user.photoURL,
      },
    });
  } catch (error) {
    res.status(500).json({
      message: "Login failed",
    });
  }
});


// Home route
app.get("/", (req, res) => {
  res.send("KindBridge Server is Running!");
});

// Register API
app.post("/api/register", async (req, res) => {
  try {
    const { name, email, photoURL, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        message: "Name, email and password are required",
      });
    }

    if (password.length < 6 ||
        !/[A-Z]/.test(password) ||
        !/[a-z]/.test(password)) {
      return res.status(400).json({
        message: "Password must have uppercase, lowercase and at least 6 characters",
      });
    }

    const existingUser = await usersCollection.findOne({ email });

    if (existingUser) {
      return res.status(409).json({
        message: "Email already registered",
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = {
      name,
      email,
      photoURL: photoURL || "",
      password: hashedPassword,
      createdAt: new Date(),
    };

    await usersCollection.insertOne(newUser);

    res.status(201).json({
      message: "Registration successful",
    });
  } catch (error) {
    res.status(500).json({ message: "Registration failed" });
  }
});

// Database test
app.get("/api/test-db", (req, res) => {
  res.json({
    success: true,
    message: "MongoDB Database Connected!",
    database: "kindbridgeDB"
  });
});

// Get upcoming events
app.get("/api/events", async (req, res) => {
  try {
    const events = await eventsCollection
      .find({ eventDate: { $gt: new Date().toISOString() } })
      .sort({ eventDate: 1 })
      .toArray();

    res.json(events);
  } catch (error) {
    res.status(500).json({ message: "Failed to load events" });
  }
});

// Get recent 6 upcoming events
app.get("/api/recent-events", async (req, res) => {
  try {
    const events = await eventsCollection
      .find({ eventDate: { $gt: new Date().toISOString() } })
      .sort({ eventDate: 1 })
      .limit(6)
      .toArray();

    res.json(events);
  } catch (error) {
    res.status(500).json({ message: "Failed to load events" });
  }
});

// Get event details
app.get("/api/events/:id", async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid event ID" });
    }

    const event = await eventsCollection.findOne({
      _id: new ObjectId(req.params.id)
    });

    if (!event) {
      return res.status(404).json({ message: "Event not found" });
    }

    res.json(event);
  } catch (error) {
    res.status(500).json({ message: "Failed to load event" });
  }
});

// Create event - protected
app.post("/api/events", verifyToken, async (req, res) => {
  try {
    const {
      title,
      description,
      eventType,
      image,
      location,
      eventDate
    } = req.body;

    if (
      !title?.trim() ||
      !description?.trim() ||
      !eventType ||
      !image?.trim() ||
      !location?.trim() ||
      !eventDate
    ) {
      return res.status(400).json({ message: "All fields are required" });
    }

    const parsedDate = new Date(eventDate);

    if (isNaN(parsedDate.getTime()) || parsedDate <= new Date()) {
      return res.status(400).json({ message: "Event date must be in the future" });
    }

    const event = {
      title: title.trim(),
      description: description.trim(),
      eventType,
      image: image.trim(),
      location: location.trim(),
      eventDate: parsedDate.toISOString(),
      userEmail: req.user.email,
      createdAt: new Date().toISOString()
    };

    const result = await eventsCollection.insertOne(event);

    res.status(201).json({
      success: true,
      message: "Event created successfully",
      insertedId: result.insertedId
    });
  } catch (error) {
    res.status(500).json({ message: "Failed to create event" });
  }
});

// Manage own events
app.get("/api/my-events", verifyToken, async (req, res) => {
  try {
    const events = await eventsCollection
      .find({ userEmail: req.user.email })
      .sort({ createdAt: -1 })
      .toArray();

    res.json(events);
  } catch (error) {
    res.status(500).json({ message: "Failed to load your events" });
  }
});

// Update own event
app.put("/api/events/:id", verifyToken, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid event ID" });
    }

    const allowed = [
      "title",
      "description",
      "eventType",
      "image",
      "location",
      "eventDate"
    ];

    const updates = {};

    for (const key of allowed) {
      if (req.body[key] !== undefined) {
        updates[key] = req.body[key];
      }
    }

    if (updates.eventDate) {
      const date = new Date(updates.eventDate);
      if (isNaN(date.getTime()) || date <= new Date()) {
        return res.status(400).json({ message: "Event date must be in the future" });
      }
      updates.eventDate = date.toISOString();
    }

    const result = await eventsCollection.updateOne(
      {
        _id: new ObjectId(req.params.id),
        userEmail: req.user.email
      },
      { $set: updates }
    );

    if (!result.matchedCount) {
      return res.status(404).json({ message: "Event not found or not yours" });
    }

    res.json({ success: true, message: "Event updated successfully" });
  } catch (error) {
    res.status(500).json({ message: "Failed to update event" });
  }
});

// Delete own event
app.delete("/api/events/:id", verifyToken, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid event ID" });
    }

    const result = await eventsCollection.deleteOne({
      _id: new ObjectId(req.params.id),
      userEmail: req.user.email
    });

    if (!result.deletedCount) {
      return res.status(404).json({ message: "Event not found or not yours" });
    }

    await joinedCollection.deleteMany({
      eventId: req.params.id
    });

    res.json({ success: true, message: "Event deleted successfully" });
  } catch (error) {
    res.status(500).json({ message: "Failed to delete event" });
  }
});

// Join event - protected
app.post("/api/events/:id/join", verifyToken, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid event ID" });
    }

    const event = await eventsCollection.findOne({
      _id: new ObjectId(req.params.id),
      eventDate: { $gt: new Date().toISOString() }
    });

    if (!event) {
      return res.status(404).json({ message: "Upcoming event not found" });
    }

    const alreadyJoined = await joinedCollection.findOne({
      eventId: req.params.id,
      userEmail: req.user.email
    });

    if (alreadyJoined) {
      return res.status(409).json({ message: "You already joined this event" });
    }

    await joinedCollection.insertOne({
      eventId: req.params.id,
      userEmail: req.user.email,
      joinedAt: new Date().toISOString()
    });

    res.status(201).json({
      success: true,
      message: "Event joined successfully"
    });
  } catch (error) {
    res.status(500).json({ message: "Failed to join event" });
  }
});

// Joined events
app.get("/api/joined-events", verifyToken, async (req, res) => {
  try {
    const joined = await joinedCollection
      .find({ userEmail: req.user.email })
      .toArray();

    const ids = joined.map(item => {
      return ObjectId.isValid(item.eventId)
        ? new ObjectId(item.eventId)
        : null;
    }).filter(Boolean);

    const events = await eventsCollection
      .find({ _id: { $in: ids } })
      .sort({ eventDate: 1 })
      .toArray();

    res.json(events);
  } catch (error) {
    res.status(500).json({ message: "Failed to load joined events" });
  }
});

// Start server
async function startServer() {
  try {
    await client.connect();

    const db = client.db("kindbridgeDB");

    eventsCollection = db.collection("events");
    joinedCollection = db.collection("joinedEvents");

    usersCollection = db.collection("users");

    await joinedCollection.createIndex(
      { eventId: 1, userEmail: 1 },
      { unique: true }
    );

    console.log("MongoDB Connected Successfully!");

    const PORT = process.env.PORT || 5000;

    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Connection Error:", error);
    process.exit(1);
  }
}

startServer();
