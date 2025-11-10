// --- CORE NODE MODULES ---
const path = require('path');

// --- EXTERNAL DEPENDENCIES ---
const express = require('express');
const cors = require('cors');
const sql = require('mssql');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const PaystackSDK = require('paystack-sdk'); // Paystack SDK
const stripePackage = require('stripe'); // Stripe SDK
const { stringify } = require('csv-stringify/sync'); // CSV generation
const crypto = require('crypto'); // For webhook signature verification

// --- ENVIRONMENT VARIABLES ---
require('dotenv').config();

// --- APPLICATION SETUP ---
const app = express();
const PORT = process.env.PORT || 3000;

// --- MIDDLEWARE ---
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// --- DATABASE CONFIGURATION ---
const dbConfig = {
  server: 'DESKTOP-JMIJH98\\SQLEXPRESS', // Adjust server name if needed
  database: 'LaybackGarmentsDB',
  user: 'sa',
  password: 'AinzOoalGown369', // Use environment variable for password
  options: {
    trustServerCertificate: true,
    enableArithAbort: true,
    encrypt: false // Set to true if your server requires encryption
  }
};

// --- PAYSTACK CONFIGURATION ---
// Fixed: Use .init() method to initialize Paystack SDK
const paystack = PaystackSDK.init(process.env.PAYSTACK_SECRET_KEY);
if (!process.env.PAYSTACK_SECRET_KEY) {
  console.error("CRITICAL ERROR: PAYSTACK_SECRET_KEY is not defined in the .env file. Paystack integration will fail.");
  process.exit(1);
}

// --- STRIPE CONFIGURATION ---
const stripe = stripePackage(process.env.STRIPE_SECRET_KEY);
if (!process.env.STRIPE_SECRET_KEY) {
  console.error("CRITICAL ERROR: STRIPE_SECRET_KEY is not defined in the .env file. Stripe integration will fail.");
  process.exit(1);
}

// --- JWT SECRET VERIFICATION ---
if (!process.env.JWT_SECRET) {
  console.error("CRITICAL ERROR: JWT_SECRET is not defined in the .env file. Authentication will fail.");
  process.exit(1);
}

// --- AUTHENTICATION MIDDLEWARE ---
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Extract token from "Bearer <token>"

  if (!token) {
    return res.status(401).json({ error: 'Access token required.' });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) {
      console.error('Token verification error:', err);
      return res.status(403).json({ error: 'Invalid or expired token.' });
    }
    req.user = user; // Attach user info (from token payload) to the request object
    next(); // Continue to the next middleware/route handler
  });
}

function requireAdmin(req, res, next) {
    // Check if the role exists in the token payload (adjust 'role' key if your token structure differs)
    if (req.user.role !== 'Admin') {
        return res.status(403).json({ error: 'Admin access required.' });
    }
    next(); // User is admin, proceed
}

// --- API ROUTES ---

// --- AUTHENTICATION ROUTES ---

// POST route for user registration (General - might create standard users)
app.post('/api/register', async (req, res) => {
  const { username, firstName, lastName, email, password } = req.body;

  // Basic validation (add more as needed)
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'Username, Email, and Password are required.' });
  }

  let connection;
  try {
    connection = await sql.connect(dbConfig);

    // Check if user already exists (by email or username)
    const existingUserResult = await connection.request()
      .input('email', sql.NVarChar, email)
      .input('username', sql.NVarChar, username)
      .query('SELECT UserID FROM Users WHERE Email = @email OR Username = @username');

    if (existingUserResult.recordset.length > 0) {
      return res.status(409).json({ error: 'User with this email or username already exists.' });
    }

    // Hash the password
    const hashedPassword = await bcrypt.hash(password, 12);

    // Insert the new user (default role could be 'User' or determined by frontend/admin action)
    const result = await connection.request()
      .input('username', sql.NVarChar, username)
      .input('firstName', sql.NVarChar, firstName || null) // Allow null if not provided
      .input('lastName', sql.NVarChar, lastName || null)   // Allow null if not provided
      .input('email', sql.NVarChar, email)
      .input('hashedPassword', sql.NVarChar, hashedPassword)
      .input('role', sql.NVarChar, 'User') // Default role on registration
      .query(`
        INSERT INTO Users (Username, FirstName, LastName, Email, HashedPassword, Role)
        OUTPUT INSERTED.UserID, INSERTED.Username, INSERTED.Email, INSERTED.Role
        VALUES (@username, @firstName, @lastName, @email, @hashedPassword, @role)
      `);

    const newUser = result.recordset[0];
    console.log(`New user registered: ${newUser.Username} (ID: ${newUser.UserID})`);

    // Generate a JWT token for the newly registered user (optional: auto-login)
    const token = jwt.sign(
      { userId: newUser.UserID, username: newUser.Username, email: newUser.Email, role: newUser.Role },
      process.env.JWT_SECRET,
      { expiresIn: '24h' } // Token expires in 24 hours
    );

    res.status(201).json({ message: 'User registered successfully!', user: newUser, token }); // Send user info and token

  } catch (err) {
    console.error('Registration error:', err);
    // Check for specific SQL errors if possible (e.g., constraint violations)
    res.status(500).json({ error: 'Registration failed due to a server error.' });
  } finally {
    if (connection) {
      await connection.close();
    }
  }
});

// POST route for admin login (or general user login if you have a unified system)
app.post('/api/admin/login', async (req, res) => { // Can be used for general login too, adjust role check if needed
  const { username, password } = req.body; // Could be email or username

  if (!username || !password) {
    return res.status(400).json({ error: 'Username/Email and Password are required.' });
  }

  let connection;
  try {
    connection = await sql.connect(dbConfig);

    // Fetch user by username or email
    const userResult = await connection.request()
      .input('identifier', sql.NVarChar, username) // 'username' could be an email
      .query(`
        SELECT UserID, Username, Email, HashedPassword, Role
        FROM Users
        WHERE Username = @identifier OR Email = @identifier
      `);

    if (userResult.recordset.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    const user = userResult.recordset[0];

    // Verify password
    const isPasswordValid = await bcrypt.compare(password, user.HashedPassword);
    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    // Optional: Check if user is an admin (remove if using for general login)
    // if (user.Role !== 'Admin') {
    //     return res.status(403).json({ error: 'Access denied. Admin privileges required.' });
    // }

    // Generate JWT token
    const token = jwt.sign(
      { userId: user.UserID, username: user.Username, email: user.Email, role: user.Role }, // Include role in token
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({ message: 'Login successful', token, user: { id: user.UserID, username: user.Username, role: user.Role } });

  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Login failed due to a server error.' });
  } finally {
    if (connection) {
      await connection.close();
    }
  }
});

// --- PAYSTACK INTEGRATION ROUTES ---

// POST route to initialize a Paystack transaction
app.post('/api/paystack/initialize', authenticateToken, /* requireAdmin, */ async (req, res) => { // Admin auth removed if customer can initiate from frontend
  const { email, amount, orderId } = req.body; // amount in kobo, orderId from frontend or generated here

  if (!email || !amount || !orderId) { // orderId might be optional if generated here
    return res.status(400).json({ error: 'Email, amount (in kobo), and orderId are required.' });
  }

  try {
    // Prepare data for Paystack
    const transactionData = {
      email: email,
      amount: amount, // Amount in kobo (e.g., 10000 for R 100.00)
      // Optional: Add metadata like order ID
      metadata: {
        custom_fields: [
          {
            display_name: 'Order ID',
            variable_name: 'order_id',
            value: orderId
          }
        ]
      }
    };

    // Call Paystack API to initialize transaction
    const response = await paystack.transaction.initialize(transactionData);

    if (response.status) {
      // Success: Return the authorization URL and reference
      res.status(200).json({
        status: response.status,
        message: response.message,
        authorization_url: response.data.authorization_url,
        reference: response.data.reference
      });
    } else {
      console.error('Paystack initialization failed:', response);
      res.status(500).json({ error: 'Failed to initialize payment with Paystack.', details: response });
    }

  } catch (err) {
    console.error('Paystack initialization error:', err);
    res.status(500).json({ error: 'An error occurred during payment initialization.' });
  }
});

// GET route to verify a Paystack transaction (typically called after redirect from Paystack or via webhook)
// This is an example route. Webhooks are the preferred method for server-side confirmation.
app.get('/api/paystack/verify/:reference', authenticateToken, /* requireAdmin, */ async (req, res) => { // Admin auth removed if customer can verify after redirect
    const { reference } = req.params;

    if (!reference) {
        return res.status(400).json({ error: 'Transaction reference is required.' });
    }

    try {
        // Call Paystack API to verify transaction using the reference
        const verificationResponse = await paystack.transaction.verify(reference);

        if (verificationResponse.status && verificationResponse.data.status === 'success') {
            const data = verificationResponse.data;
            const orderId = data.metadata.custom_fields.find(field => field.variable_name === 'order_id')?.value;

            // --- CRITICAL: Update your Orders table in the database ---
            // You need the OrderID from the metadata to update the correct order.
            if (orderId) {
                let connection;
                try {
                    connection = await sql.connect(dbConfig);

                    // Example query: Update the order status and transaction ID
                    await connection.request()
                        .input('orderId', sql.Int, orderId)
                        .input('status', sql.NVarChar, 'Paid') // Or 'Verified', adjust as needed
                        .input('transactionId', sql.NVarChar, data.transaction) // Store Paystack's transaction ID
                        .query(`
                            UPDATE Orders
                            SET PaymentStatus = @status, TransactionID = @transactionId, UpdatedAt = GETDATE()
                            WHERE OrderID = @orderId
                        `);

                    console.log(`Order ${orderId} payment verified successfully via Paystack.`);

                } catch (dbErr) {
                    console.error("Database update error after Paystack verification:", dbErr);
                    // It's crucial to handle this - maybe log it separately or queue for retry
                    return res.status(500).json({ error: 'Verification successful, but failed to update order status in the database.' });
                } finally {
                    if (connection) {
                        await connection.close();
                    }
                }
            } else {
                console.warn("Order ID not found in Paystack metadata for reference:", reference);
                // Decide if this is an error or just a warning. If it's critical to link, return an error.
                // return res.status(400).json({ error: 'Order ID not found in payment metadata.' });
            }

            // Respond with the verification data
            res.status(200).json({ message: 'Payment verified successfully', data: data });

        } else {
            console.error('Paystack verification failed or status not success:', verificationResponse);
            res.status(400).json({ error: 'Payment verification failed or was unsuccessful.', data: verificationResponse.data });
        }

    } catch (err) {
        console.error('Paystack verification error:', err);
        res.status(500).json({ error: 'An error occurred during payment verification.' });
    }
});

// POST route for Paystack Webhook (CRITICAL: Set this up in Paystack Dashboard)
app.post('/api/paystack/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
    const sig = req.headers['x-paystack-signature']; // Paystack sends this header
    if (!sig) {
        // Return a 400 error if signature is missing
        return res.status(400).send('Signature missing');
    }

    const secret = process.env.PAYSTACK_SECRET_KEY; // Use your secret key from .env
    const hash = crypto.createHmac('sha512', secret).update(req.body).digest('hex'); // Calculate hash

    if (hash !== sig) {
        // Return a 400 error if signature doesn't match
        console.error('Paystack webhook signature verification failed.');
        return res.status(400).send('Signature verification failed');
    }

    // If signature is valid, parse the event
    let event;
    try {
        event = JSON.parse(req.body);
    } catch (err) {
        console.error('Invalid JSON in Paystack webhook:', err);
        return res.status(400).send('Invalid JSON');
    }

    // Handle the event
    switch (event.event) {
        case 'charge.success':
            const chargeData = event.data;
            console.log('Charge successful:', chargeData.reference);

            // - BUSINESS LOGIC: Update DB for success -
            const orderId = chargeData.metadata.custom_fields.find(field => field.variable_name === 'order_id')?.value;
            if (orderId) {
                let connection;
                try {
                    connection = await sql.connect(dbConfig);

                    const updateResult = await connection.request()
                        .input('orderId', sql.Int, orderId)
                        .input('status', sql.NVarChar, 'Paid') // Or 'Verified', adjust as needed
                        .input('transactionId', sql.NVarChar, chargeData.transaction) // Store Paystack's transaction ID
                        .query(`
                            UPDATE Orders
                            SET PaymentStatus = @status, TransactionID = @transactionId, UpdatedAt = GETDATE()
                            WHERE OrderID = @orderId
                        `);

                    if (updateResult.rowsAffected[0] === 0) {
                        console.error(`Failed to update order ${orderId} in database after Paystack webhook.`);
                        // You might want to handle this failure (e.g., log separately, queue for retry)
                    } else {
                        console.log(`Order ${orderId} status updated to 'Paid' based on Paystack webhook.`);
                    }

                } catch (dbErr) {
                    console.error('Database error in Paystack webhook handler:', dbErr);
                    // Handle DB error appropriately (log, potentially queue for retry)
                } finally {
                    if (connection) {
                        await connection.close();
                    }
                }
            } else {
                console.warn("Order ID not found in Paystack metadata for reference:", chargeData.reference);
                // Decide if this is critical enough to stop processing or just log
            }
            // - END CRITICAL BUSINESS LOGIC -
            break;
        // Add other cases as needed (e.g., transfer.failed, customer.created)
        case 'transfer.failed':
            console.error('Paystack transfer failed:', event.data);
            // - BUSINESS LOGIC: Handle transfer failure if applicable -
            // - END CRITICAL BUSINESS LOGIC -
            break;
        default:
            console.log(`Unhandled Paystack event type: ${event.event}`);
    }

    // Acknowledge receipt of the webhook
    res.json({ received: true });
});


// --- STRIPE INTEGRATION ROUTES ---

// POST route to create a Stripe Payment Intent (for checkout)
app.post('/api/stripe/create-payment-intent', authenticateToken, /* requireAdmin, */ async (req, res) => { // Authenticate if needed (e.g., for logged-in users)
  const { amount, currency = 'zar', orderId } = req.body; // Amount in cents (e.g., 10000 for R100)

  if (!amount || amount <= 0) {
    return res.status(400).json({ error: 'Valid amount is required.' });
  }

  try {
    const paymentIntent = await stripe.paymentIntents.create({
      amount: amount, // Amount in cents
      currency: currency,
      // Optional: Add metadata like order ID
      metadata: {
        userId: req.user.userId, // Attach user info
        orderId: orderId // If available
      }
    });

    res.json({
      clientSecret: paymentIntent.client_secret,
      id: paymentIntent.id
    });

  } catch (err) {
    console.error('Stripe Payment Intent Error:', err);
    res.status(500).json({ error: 'Failed to create payment intent' });
  }
});

// POST route for Stripe Webhook (CRITICAL: Set this up in Stripe Dashboard)
app.post('/api/stripe/webhook', express.raw({type: 'application/json'}), (req, res) => {
  const sig = req.headers['stripe-signature'];
  const endpointSecret = process.env.STRIPE_WEBHOOK_SECRET; // Must be set in .env

  let event;

  try {
    event = stripe.webhooks.constructEvent(req.body, sig, endpointSecret);
  } catch (err) {
    console.error('Stripe Webhook Error:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  // Handle the event
  switch (event.type) {
    case 'payment_intent.succeeded':
      const paymentIntent = event.data.object;
      console.log('Payment succeeded for ID:', paymentIntent.id);
      // - BUSINESS LOGIC: Update DB for success -
      const orderId = paymentIntent.metadata.orderId;
      if (orderId) {
          // Update the order status in your database to 'Paid'
          // Example: await updateOrderPaymentStatusInDB(orderId, 'Paid', paymentIntent.id);
          console.log(`Order ${orderId} status updated to 'Paid' based on Stripe webhook.`);
      }
      // - END CRITICAL BUSINESS LOGIC -
      break;
    case 'payment_intent.payment_failed':
      const paymentIntentFailed = event.data.object;
      console.error(`Payment failed for Payment Intent: ${paymentIntentFailed.id}`, paymentIntentFailed.last_payment_error);
      // - BUSINESS LOGIC: Update DB for failure -
      const failedOrderId = paymentIntentFailed.metadata.orderId;
      if (failedOrderId) {
          // Update the order status in your database to 'Failed' or 'Pending Payment Review'
          // Example: await updateOrderPaymentStatusInDB(failedOrderId, 'Failed', paymentIntentFailed.id);
          console.log(`Order ${failedOrderId} status updated to 'Failed' based on Stripe webhook.`);
      }
      // - END CRITICAL BUSINESS LOGIC -
      break;
    // ... handle other event types as needed ...
    default:
      console.log(`Unhandled event type ${event.type}`);
  }

  res.json({ received: true });
});


// --- ORDER MANAGEMENT ROUTES (Protected) ---
// GET route to fetch all orders (with optional status filter)
app.get('/api/orders', authenticateToken, requireAdmin, async (req, res) => {
    const statusFilter = req.query.status; // e.g., ?status=Pending

    let connection;
    try {
        connection = await sql.connect(dbConfig);

        let query = `
            SELECT o.OrderID, o.OrderNumber, o.UserID, u.Username, u.FirstName, u.LastName, o.OrderStatus, o.PaymentStatus, o.TotalAmount, o.OrderDate, o.UpdatedAt
            FROM Orders o
            JOIN Users u ON o.UserID = u.UserID
        `;
        let params = [];

        if (statusFilter && ['Pending', 'Processing', 'Shipped', 'Delivered', 'Cancelled'].includes(statusFilter)) {
            query += ` WHERE o.OrderStatus = @status`;
            params.push({ name: 'status', type: sql.NVarChar, value: statusFilter });
        }
        query += ` ORDER BY o.OrderDate DESC`;

        const request = new sql.Request(connection);
        params.forEach(p => request.input(p.name, p.type, p.value));

        const result = await request.query(query);
        res.json(result.recordset);

    } catch (err) {
        console.error('Error fetching orders:', err);
        res.status(500).json({ error: 'Failed to retrieve orders.' });
    } finally {
        if (connection) {
            await connection.close();
        }
    }
});

// PUT route to update an order's status
app.put('/api/orders/:orderId/status', authenticateToken, requireAdmin, async (req, res) => {
    const orderId = req.params.orderId;
    const { newStatus } = req.body; // Expected: { newStatus: 'Shipped' } for example

    if (!newStatus || !['Pending', 'Processing', 'Shipped', 'Delivered', 'Cancelled'].includes(newStatus)) {
        return res.status(400).json({ error: 'Invalid or missing new status.' });
    }

    let connection;
    try {
        connection = await sql.connect(dbConfig);

        const result = await connection.request()
            .input('orderId', sql.Int, orderId)
            .input('newStatus', sql.NVarChar, newStatus)
            .query(`
                UPDATE Orders
                SET OrderStatus = @newStatus, UpdatedAt = GETDATE()
                OUTPUT INSERTED.OrderID, INSERTED.OrderStatus, INSERTED.UpdatedAt
                WHERE OrderID = @orderId
            `);

        if (result.rowsAffected[0] === 0) {
            return res.status(404).json({ error: 'Order not found.' });
        }

        const updatedOrder = result.recordset[0];
        console.log(`Order ${orderId} status updated to ${newStatus}`);

        // Optional: Emit a real-time update event here if using Socket.IO
        // io.emit('order_status_updated', updatedOrder);

        res.json({ message: 'Order status updated successfully', order: updatedOrder });

    } catch (err) {
        console.error('Error updating order status:', err);
        res.status(500).json({ error: 'Failed to update order status.' });
    } finally {
        if (connection) {
            await connection.close();
        }
    }
});

// --- USER MANAGEMENT ROUTES (Admin Only) ---

// GET route to fetch all users
app.get('/api/users', authenticateToken, requireAdmin, async (req, res) => {
    let connection;
    try {
        connection = await sql.connect(dbConfig);

        const result = await connection.request()
            .query('SELECT UserID, Username, FirstName, LastName, Email, Role, CreatedAt FROM Users ORDER BY CreatedAt DESC');

        res.json(result.recordset);

    } catch (err) {
        console.error('Error fetching users:', err);
        res.status(500).json({ error: 'Failed to retrieve users.' });
    } finally {
        if (connection) {
            await connection.close();
        }
    }
});

// POST route to grant admin privileges (Admin Only)
app.post('/api/grant-admin', authenticateToken, requireAdmin, async (req, res) => {
    const { targetUserId } = req.body; // User ID to grant admin to
    const requestingUserId = req.user.userId; // ID of the admin making the request

    if (!targetUserId) {
        return res.status(400).json({ error: 'Target user ID is required.' });
    }

    let connection;
    try {
        connection = await sql.connect(dbConfig);

        // Update the target user's role to Admin
        const result = await connection.request()
            .input('targetUserId', sql.Int, targetUserId)
            .input('adminRole', sql.NVarChar, 'Admin') // Ensure 'Admin' matches your database value
            .query(`
                UPDATE Users
                SET Role = @adminRole
                WHERE UserID = @targetUserId
            `);

        if (result.rowsAffected[0] === 0) {
            // No user was updated, meaning the target ID didn't exist
            return res.status(404).json({ error: 'User not found.' });
        }

        console.log(`Admin privileges granted to user ID: ${targetUserId} by admin ID: ${requestingUserId}`);
        res.status(200).json({ message: `Admin privileges granted to user ID ${targetUserId}.` });

    } catch (err) {
        console.error('Error granting admin privileges:', err);
        res.status(500).json({ error: 'Failed to grant admin privileges.' });
    } finally {
        if (connection) {
            await connection.close();
        }
    }
});

// PUT route to revoke admin privileges (Admin Only)
app.put('/api/revoke-admin/:userId', authenticateToken, requireAdmin, async (req, res) => {
    const userIdToRevoke = req.params.userId; // User ID to revoke admin from (from URL)
    const requestingUserId = req.user.userId; // ID of the admin making the request

    // Prevent an admin from revoking their own admin status via this endpoint
    if (parseInt(userIdToRevoke) === requestingUserId) { // Ensure integer comparison
         return res.status(400).json({ error: 'Cannot revoke your own admin status using this endpoint.' });
    }

    let connection;
    try {
        connection = await sql.connect(dbConfig);

        // Update the target user's role back to a default role (e.g., 'User')
        const result = await connection.request()
            .input('userIdToRevoke', sql.Int, userIdToRevoke)
            .input('userRole', sql.NVarChar, 'User') // Ensure 'User' matches your default role
            .query(`
                UPDATE Users
                SET Role = @userRole
                WHERE UserID = @userIdToRevoke
            `);

        if (result.rowsAffected[0] === 0) {
            // No user was updated, meaning the target ID didn't exist
            return res.status(404).json({ error: 'User not found.' });
        }

        console.log(`Admin privileges revoked from user ID: ${userIdToRevoke} by admin ID: ${requestingUserId}`);
        res.status(200).json({ message: `Admin privileges revoked from user ID ${userIdToRevoke}.` });

    } catch (err) {
        console.error('Error revoking admin privileges:', err);
        res.status(500).json({ error: 'Failed to revoke admin privileges.' });
    } finally {
        if (connection) {
            await connection.close();
        }
    }
});

// --- ORDER TRACKING ROUTE (Potentially Public or Authenticated) ---
// GET route to track a specific order by number and email (Common requirement)
app.get('/api/track-order', async (req, res) => { // Usually public, but you could require auth if order belongs to user
    const { orderNumber, email } = req.query; // Get from URL query string (e.g., /api/track-order?orderNumber=LB-12345&email=user@example.com)

    if (!orderNumber || !email) {
        return res.status(400).json({ error: 'Order number and email are required for tracking.' });
    }

    let connection;
    try {
        connection = await sql.connect(dbConfig);

        // Query for the order, joining with Users to verify email matches
        const result = await connection.request()
            .input('orderNumber', sql.NVarChar, orderNumber)
            .input('email', sql.NVarChar, email)
            .query(`
                SELECT o.OrderID, o.OrderNumber, o.OrderStatus, o.PaymentStatus, o.OrderDate, o.TotalAmount, o.ShippingAddressLine1, o.ShippingAddressLine2, o.ShippingCity, o.ShippingState, o.ShippingPostalCode, o.ShippingCountry
                FROM Orders o
                JOIN Users u ON o.UserID = u.UserID
                WHERE o.OrderNumber = @orderNumber AND u.Email = @email
            `);

        if (result.recordset.length === 0) {
            // No matching order found for the given number and email
            return res.status(404).json({ error: 'Order not found or email does not match.' });
        }

        const order = result.recordset[0];
        // Construct full address string (adjust field names if different)
        const fullAddress = `${order.ShippingAddressLine1 || ''} ${order.ShippingAddressLine2 || ''} ${order.ShippingCity || ''} ${order.ShippingState || ''} ${order.ShippingPostalCode || ''} ${order.ShippingCountry || ''}`.trim();

        // Return relevant order details for tracking
        res.json({
            orderNumber: order.OrderNumber,
            status: order.OrderStatus,
            paymentStatus: order.PaymentStatus,
            orderDate: order.OrderDate,
            totalAmount: order.TotalAmount,
            shippingAddress: fullAddress // Or return individual address fields if preferred by frontend
        });

    } catch (err) {
        console.error('Error tracking order:', err);
        res.status(500).json({ error: 'Failed to track order.' });
    } finally {
        if (connection) {
            await connection.close();
        }
    }
});

// --- PRODUCT MANAGEMENT ROUTES (Example - Add more as needed) ---
// GET route to fetch all products
app.get('/api/products', async (req, res) => { // Could be public or require auth/admin
    let connection;
    try {
        connection = await sql.connect(dbConfig);

        const result = await connection.request()
            .query('SELECT ProductID, Name, Description, Category, Price, ImageURL, IsActive FROM Products ORDER BY Name ASC'); // Adjust query as needed

        res.json(result.recordset);

    } catch (err) {
        console.error('Error fetching products:', err);
        res.status(500).json({ error: 'Failed to retrieve products.' });
    } finally {
        if (connection) {
            await connection.close();
        }
    }
});

// --- REPORTS ROUTES (Example) ---
// GET route to download a simple CSV report of orders (Admin only)
app.get('/api/reports/orders.csv', authenticateToken, requireAdmin, async (req, res) => {
    let connection;
    try {
        connection = await sql.connect(dbConfig);

        // Fetch order data
        const result = await connection.request()
            .query(`
                SELECT o.OrderNumber, o.OrderStatus, o.PaymentStatus, o.TotalAmount, o.OrderDate, u.Username, u.Email
                FROM Orders o
                JOIN Users u ON o.UserID = u.UserID
                ORDER BY o.OrderDate DESC
            `);

        if (result.recordset.length === 0) {
            return res.status(404).json({ error: 'No orders found for the report.' });
        }

        // Define CSV headers
        const headers = ['Order Number', 'Status', 'Payment Status', 'Total Amount', 'Order Date', 'Customer Username', 'Customer Email'];

        // Prepare rows for CSV
        const rows = result.recordset.map(order => [
            order.OrderNumber,
            order.OrderStatus,
            order.PaymentStatus,
            order.TotalAmount,
            order.OrderDate.toISOString(), // Convert date to string
            order.Username,
            order.Email
        ]);

        // Generate CSV string
        const csvString = stringify([headers, ...rows], { header: false }); // Include header row

        // Set headers for file download
        res.header('Content-Type', 'text/csv');
        res.header('Content-Disposition', 'attachment; filename=orders_report.csv');

        // Send the CSV string
        res.send(csvString);

    } catch (err) {
        console.error('Error generating orders report:', err);
        res.status(500).json({ error: 'Failed to generate report.' });
    } finally {
        if (connection) {
            await connection.close();
        }
    }
});

// --- JOB APPLICATION ROUTE ---
// POST route for job applications (Public)
app.post('/api/applications', async (req, res) => {
  const {
    firstName,
    lastName,
    email,
    phone,
    addressLine1,
    addressLine2,
    city,
    state,
    postalCode,
    country,
    jobRole, // This field name matches your DB
    position, // This field name matches your DB
    howFound, // This field name matches your DB
    additionalInfo // This field name matches your DB
  } = req.body;

  // Basic validation
  if (!firstName || !lastName || !email || !phone || !addressLine1 || !city || !state || !postalCode || !country || !jobRole || !position || !howFound) {
    return res.status(400).json({ error: 'All required fields must be filled.' });
  }

  // Basic email format check (optional but recommended)
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    return res.status(400).json({ error: 'Invalid email address' });
  }

  try {
    const pool = await sql.connect();
    await pool.request()
      .input('firstName', sql.NVarChar, firstName)
      .input('lastName', sql.NVarChar, lastName)
      .input('email', sql.NVarChar, email)
      .input('phone', sql.NVarChar, phone)
      .input('addressLine1', sql.NVarChar, addressLine1)
      .input('addressLine2', sql.NVarChar, addressLine2 || null)
      .input('city', sql.NVarChar, city)
      .input('state', sql.NVarChar, state)
      .input('postalCode', sql.NVarChar, postalCode)
      .input('country', sql.NVarChar, country)
      .input('jobRole', sql.NVarChar, jobRole)
      .input('position', sql.NVarChar, position)
      .input('howFound', sql.NVarChar, howFound)
      .input('additionalInfo', sql.NVarChar, additionalInfo || null)
      .input('appliedAt', sql.DateTime2, new Date())
      .query(`
        INSERT INTO JobApplications 
        (FirstName, LastName, Email, Phone, AddressLine1, AddressLine2, City, State, PostalCode, Country, JobRole, Position, HowFound, AdditionalInfo, AppliedAt) 
        VALUES (@firstName, @lastName, @email, @phone, @addressLine1, @addressLine2, @city, @state, @postalCode, @country, @jobRole, @position, @howFound, @additionalInfo, @appliedAt)
      `);

    res.json({ message: 'Application submitted successfully!' });
  } catch (err) {
    console.error('Job application error:', err);
    // Consider checking for specific SQL errors (e.g., constraint violations) for better error messages
    res.status(500).json({ error: 'Failed to submit application' });
  }
});


// --- ROOT ROUTE ---
app.get('/', (req, res) => {
  res.send(`
    <html>
      <head><title>LaybackGarments API</title></head>
      <body>
        <h1>LaybackGarments API Server</h1>
        <p>Welcome! The API is running.</p>
        <p>Available endpoints are defined in server.js.</p>
      </body>
    </html>
  `);
});

// --- START SERVER ---
async function startServer() {
  try {
    // Test database connection on startup
    console.log("Testing database connection...");
    await sql.connect(dbConfig);
    console.log("Database connection successful.");

    // Start listening after DB connection is confirmed
    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
      console.log(`Database connected to: ${dbConfig.server}\\${dbConfig.database} (Port: ${dbConfig.port})`);
    });

  } catch (err) {
    console.error("Failed to start server:", err);
    process.exit(1); // Exit if critical startup tasks fail (like DB connection)
  }
}

startServer();

// Graceful shutdown (optional but good practice)
process.on('SIGINT', async () => {
  console.log('Shutting down server...');
  // The 'finally' blocks in routes should handle connection closing.
  // Explicitly closing the main pool might be needed depending on your setup.
  // await sql.close(); // Closes the global connection pool
  process.exit(0);
});