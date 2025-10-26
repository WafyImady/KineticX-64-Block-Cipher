**Computer_Security_Assignment_1**

🔐 KineticX-64 Cipher

A custom block cipher inspired by DES, enhanced with SHA-256–based round keys and CBC mode for improved security. Designed for educational use and lightweight encryption in IoT environments

🧠 Concept
- **Feistel Structure**: 16 rounds of encryption using XOR, rotation, and substitution.
- **SHA-256 Round Keys**: Ensures randomness and unpredictability.
- **CBC Mode**: Prevents pattern repetition in ciphertext.

⚙️ How It Works

1. Convert plaintext to binary and pad it.
2. Generate round keys using SHA-256 and rotation.
3. Encrypt each block using Feistel rounds.
4. Use CBC mode with an Initialization Vector (IV).
5. Decrypt using the same process in reverse.

✅ Strengths
- Strong diffusion via 16 rounds
- CBC mode adds randomness
- Lightweight and fast
- Easy to understand and implement

❌ Weaknesses
- Not publicly vetted
- Only supports CBC mode
- Depends on secure key and IV handling

📘 How to Run
- Clone the repository or copy the Python script. 
- Run the script in your terminal. 
- Enter your secret key and plaintext when prompted. View the generated cipher text and decrypted result.

📚 Educational Purpose
This cipher is not intended for real-world security use. It serves as a conceptual and educational demonstration of:
- How custom ciphers can be designed.
- The core differences between stream and block encryption methods.
- The role of keys, shifts, and matrix-based transformations in classical cryptography
