
const CLIENT_URL = "https://kindbridge-client.vercel.app";

const GITHUB_CALLBACK_URL =
  "https://kindbridge-server.onrender.com/api/auth/github/callback";

  const GOOGLE_CALLBACK_URL =
  "https://kindbridge-server.onrender.com/api/auth/google/callback";

// GitHub Login শুরু
app.get("/api/auth/github", (req, res) => {
  const clientId = process.env.GITHUB_CLIENT_ID;

  if (!clientId) {
    return res.status(500).send("GitHub Client ID is missing");
  }

  const stateData = `${Date.now()}-${crypto.randomBytes(16).toString("hex")}`;

  const signature = crypto
    .createHmac("sha256", process.env.JWT_SECRET)
    .update(stateData)
    .digest("hex");

  const state = `${stateData}.${signature}`;

  const githubURL = new URL("https://github.com/login/oauth/authorize");

  githubURL.searchParams.set("client_id", clientId);
  githubURL.searchParams.set("redirect_uri", GITHUB_CALLBACK_URL);
  githubURL.searchParams.set("scope", "read:user user:email");
  githubURL.searchParams.set("state", state);

  res.redirect(githubURL.toString());
});

// GitHub Callback
app.get("/api/auth/github/callback", async (req, res) => {
  try {
    const { code, state } = req.query;

    if (!code || !state || typeof state !== "string") {
      return res.redirect(`${CLIENT_URL}/login?error=github`);
    }



// Google Login 
app.get("/api/auth/google", (req, res) => {
  const clientId = process.env.GOOGLE_CLIENT_ID;

  if (!clientId) {
    return res.status(500).send("Google Client ID is missing");
  }

  const stateData = `${Date.now()}-${crypto.randomBytes(16).toString("hex")}`;

  const signature = crypto
    .createHmac("sha256", process.env.JWT_SECRET)
    .update(stateData)
    .digest("hex");

  const state = `${stateData}.${signature}`;

  const googleURL = new URL(
    "https://accounts.google.com/o/oauth2/v2/auth"
  );

  googleURL.searchParams.set("client_id", clientId);
  googleURL.searchParams.set("redirect_uri", GOOGLE_CALLBACK_URL);
  googleURL.searchParams.set("response_type", "code");
  googleURL.searchParams.set("scope", "openid email profile");
  googleURL.searchParams.set("state", state);

  res.redirect(googleURL.toString());
});


// Google Callback
app.get("/api/auth/google/callback", async (req, res) => {
  try {
    const { code, state } = req.query;

    if (!code || !state || typeof state !== "string") {
      return res.redirect(`${CLIENT_URL}/login?error=google`);
    }

    // Verify OAuth state
    const lastDot = state.lastIndexOf(".");
    const stateData = state.slice(0, lastDot);
    const receivedSignature = state.slice(lastDot + 1);

    const expectedSignature = crypto
      .createHmac("sha256", process.env.JWT_SECRET)
      .update(stateData)
      .digest("hex");

    const receivedBuffer = Buffer.from(receivedSignature, "hex");
    const expectedBuffer = Buffer.from(expectedSignature, "hex");

    const timestamp = Number(stateData.split("-")[0]);

    if (
      !stateData ||
      receivedBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(receivedBuffer, expectedBuffer) ||
      !Number.isFinite(timestamp) ||
      Date.now() - timestamp > 10 * 60 * 1000 ||
      Date.now() < timestamp
    ) {
      return res.status(400).send("Invalid or expired OAuth state");
    }

    // Get Google access token
    const tokenResponse = await fetch(
      "https://oauth2.googleapis.com/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          client_id: process.env.GOOGLE_CLIENT_ID,
          client_secret: process.env.GOOGLE_CLIENT_SECRET,
          code,
          redirect_uri: GOOGLE_CALLBACK_URL,
          grant_type: "authorization_code",
        }),
      }
    );

    const tokenData = await tokenResponse.json();

    if (!tokenResponse.ok || !tokenData.access_token) {
      return res.redirect(`${CLIENT_URL}/login?error=google`);
    }

    // Get Google profile
    const userResponse = await fetch(
      "https://www.googleapis.com/oauth2/v2/userinfo",
      {
        headers: {
          Authorization: `Bearer ${tokenData.access_token}`,
        },
      }
    );

    if (!userResponse.ok) {
      return res.redirect(`${CLIENT_URL}/login?error=google`);
    }

    const googleUser = await userResponse.json();

    if (!googleUser.email || googleUser.verified_email !== true) {
      return res.redirect(`${CLIENT_URL}/login?error=google_email`);
    }

    const user = {
      name: googleUser.name || "Google User",
      email: googleUser.email.toLowerCase(),
      photoURL: googleUser.picture || "",
    };

    // Save user in MongoDB
    await usersCollection.updateOne(
      { email: user.email },
      {
        $setOnInsert: {
          ...user,
          createdAt: new Date(),
          authProvider: "google",
        },
      },
      { upsert: true }
    );

    // Create JWT
    const token = jwt.sign(
      {
        email: user.email,
        name: user.name,
        photoURL: user.photoURL,
      },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    // Redirect to frontend
    res.redirect(
      `${CLIENT_URL}/auth/callback#token=${encodeURIComponent(token)}`
    );

  } catch (error) {
    console.error("Google OAuth Error:", error);
    res.redirect(`${CLIENT_URL}/login?error=google`);
  }
});



    // Verify OAuth state
    const lastDot = state.lastIndexOf(".");
    const stateData = state.slice(0, lastDot);
    const receivedSignature = state.slice(lastDot + 1);

    const expectedSignature = crypto
      .createHmac("sha256", process.env.JWT_SECRET)
      .update(stateData)
      .digest("hex");

    const receivedBuffer = Buffer.from(receivedSignature, "hex");
    const expectedBuffer = Buffer.from(expectedSignature, "hex");

    if (
      !stateData ||
      receivedBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(receivedBuffer, expectedBuffer) ||
      Date.now() - Number(stateData.split("-")[0]) > 10 * 60 * 1000 ||
      Date.now() < Number(stateData.split("-")[0])
    ) {
      return res.status(400).send("Invalid or expired OAuth state");
    }

    // Get GitHub access token
    const tokenResponse = await fetch(
      "https://github.com/login/oauth/access_token",
      {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          client_id: process.env.GITHUB_CLIENT_ID,
          client_secret: process.env.GITHUB_CLIENT_SECRET,
          code,
          redirect_uri: GITHUB_CALLBACK_URL,
        }),
      }
    );

    const tokenData = await tokenResponse.json();

    if (!tokenResponse.ok || !tokenData.access_token) {
      return res.redirect(`${CLIENT_URL}/login?error=github`);
    }

    // Get GitHub profile
    const githubHeaders = {
      Authorization: `Bearer ${tokenData.access_token}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "KindBridge",
    };

    const userResponse = await fetch("https://api.github.com/user", {
      headers: githubHeaders,
    });

    if (!userResponse.ok) {
      return res.redirect(`${CLIENT_URL}/login?error=github`);
    }

    const githubUser = await userResponse.json();

    // Get verified email
    const emailResponse = await fetch("https://api.github.com/user/emails", {
      headers: githubHeaders,
    });

    if (!emailResponse.ok) {
      return res.redirect(`${CLIENT_URL}/login?error=github_email`);
    }

    const emails = await emailResponse.json();

    const primaryEmail = Array.isArray(emails)
      ? emails.find((item) => item.primary && item.verified)?.email
      : null;

    if (!primaryEmail) {
      return res.redirect(`${CLIENT_URL}/login?error=github_email`);
    }

    const user = {
      name: githubUser.name || githubUser.login,
      email: primaryEmail.toLowerCase(),
      photoURL: githubUser.avatar_url || "",
    };

    // Save user in MongoDB
    await usersCollection.updateOne(
      { email: user.email },
      {
        $setOnInsert: {
          ...user,
          createdAt: new Date(),
          authProvider: "github",
        },
      },
      { upsert: true }
    );

    // Create JWT
    const token = jwt.sign(
      {
        email: user.email,
        name: user.name,
        photoURL: user.photoURL,
      },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    // Redirect to frontend
    res.redirect(
      `${CLIENT_URL}/auth/callback#token=${encodeURIComponent(token)}`
    );

  } catch (error) {
    console.error("GitHub OAuth Error:", error);
    res.redirect(`${CLIENT_URL}/login?error=github`);
  }
});
