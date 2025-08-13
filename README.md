# Secure Login API

A secure REST API for user authentication with JWT tokens, built with Node.js and Express.

## Features

- 🔐 Secure password hashing with bcrypt
- 🎫 JWT token authentication
- 🛡️ Security middleware (Helmet, CORS, Rate limiting)
- ✅ Input validation and sanitization
- 📧 Email format validation
- 🔒 Password strength requirements
- 🚀 Ready-to-use with pre-configured user

## Default User Credentials

- **Email:** `daniel@gmail.com`
- **Password:** `DanielKoren12@`

## Installation

1. Install dependencies:
```bash
npm install
```

2. Start the server:
```bash
# Development mode with auto-reload
npm run dev

# Production mode
npm start
```

The server will start on port 3000 (configurable via `config.env`).

## API Endpoints

### Authentication

#### POST `/api/auth/register`
Register a new user.

**Request Body:**
```json
{
  "email": "user@example.com",
  "password": "SecurePass123!",
  "name": "John Doe"
}
```

**Response:**
```json
{
  "message": "User registered successfully",
  "user": {
    "id": 2,
    "email": "user@example.com",
    "name": "John Doe",
    "createdAt": "2024-01-01T00:00:00.000Z"
  },
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

#### POST `/api/auth/login`
Login with existing credentials.

**Request Body:**
```json
{
  "email": "daniel@gmail.com",
  "password": "DanielKoren12@"
}
```

**Response:**
```json
{
  "message": "Login successful",
  "user": {
    "id": 1,
    "email": "daniel@gmail.com",
    "name": "Daniel Koren",
    "createdAt": "2024-01-01T00:00:00.000Z"
  },
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

#### GET `/api/auth/verify`
Verify JWT token validity.

**Headers:**
```
Authorization: Bearer <your-jwt-token>
```

**Response:**
```json
{
  "message": "Token is valid",
  "user": {
    "userId": 1,
    "email": "daniel@gmail.com"
  }
}
```

#### GET `/api/auth/profile`
Get user profile (protected route).

**Headers:**
```
Authorization: Bearer <your-jwt-token>
```

**Response:**
```json
{
  "user": {
    "id": 1,
    "email": "daniel@gmail.com",
    "name": "Daniel Koren",
    "createdAt": "2024-01-01T00:00:00.000Z"
  }
}
```

### Health Check

#### GET `/health`
Check server status.

**Response:**
```json
{
  "status": "OK",
  "message": "Server is running"
}
```

## Security Features

- **Password Hashing:** Uses bcrypt with 12 salt rounds
- **JWT Tokens:** Secure token-based authentication
- **Rate Limiting:** Prevents brute force attacks
- **Input Validation:** Email format and password strength validation
- **CORS Protection:** Configurable cross-origin resource sharing
- **Helmet:** Security headers for Express

## Password Requirements

Passwords must meet the following criteria:
- Minimum 8 characters
- At least 1 uppercase letter
- At least 1 lowercase letter
- At least 1 number
- At least 1 special character (@$!%*?&)

## Environment Variables

Create a `config.env` file in the root directory:

```env
JWT_SECRET=your-super-secret-jwt-key-change-this-in-production
PORT=3000
NODE_ENV=development
```

## Testing the API

### Using cURL

**Login:**
```bash
curl -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"daniel@gmail.com","password":"DanielKoren12@"}'
```

**Get Profile (with token):**
```bash
curl -X GET http://localhost:3000/api/auth/profile \
  -H "Authorization: Bearer YOUR_JWT_TOKEN_HERE"
```

### Using Postman

1. Import the collection
2. Set the base URL to `http://localhost:3000`
3. Use the default credentials for testing

## Production Considerations

- Change the JWT secret in `config.env`
- Use a proper database instead of in-memory storage
- Set `NODE_ENV=production`
- Use HTTPS in production
- Implement proper logging
- Add monitoring and health checks
- Consider using Redis for session management

## Error Handling

The API returns appropriate HTTP status codes and error messages:

- `400` - Bad Request (validation errors)
- `401` - Unauthorized (invalid credentials/token)
- `404` - Not Found
- `409` - Conflict (user already exists)
- `500` - Internal Server Error

## License

MIT
# Daniel-Project-Backend-Node
