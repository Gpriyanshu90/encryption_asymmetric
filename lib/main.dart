import 'dart:math';
import 'dart:typed_data';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:pointycastle/export.dart' as pc;

void main() {
  runApp(const MyApp());
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return const MaterialApp(
      debugShowCheckedModeBanner: false,
      home: RsaEncryptionPage(),
    );
  }
}

class RsaEncryptionPage extends StatefulWidget {
  const RsaEncryptionPage({super.key});

  @override
  State<RsaEncryptionPage> createState() => _RsaEncryptionPageState();
}

class _RsaEncryptionPageState extends State<RsaEncryptionPage> {
  final TextEditingController controller = TextEditingController();

  String encryptedText = "";
  String decryptedText = "";

  late pc.AsymmetricKeyPair<pc.RSAPublicKey, pc.RSAPrivateKey> keyPair;
  Uint8List? encryptedBytes;

  @override
  void initState() {
    super.initState();
    keyPair = _generateRSAKeyPair();
  }

  // 🔑 RSA KEY GENERATION (2048-bit)
  pc.AsymmetricKeyPair<pc.RSAPublicKey, pc.RSAPrivateKey> _generateRSAKeyPair() {
    final secureRandom = pc.FortunaRandom();

    final random = Random.secure();
    final seeds = List<int>.generate(32, (_) => random.nextInt(256));
    secureRandom.seed(pc.KeyParameter(Uint8List.fromList(seeds)));

    final rsaParams = pc.RSAKeyGeneratorParameters(
      BigInt.from(65537),
      2048,
      64,
    );

    final params = pc.ParametersWithRandom(rsaParams, secureRandom);

    final keyGenerator = pc.RSAKeyGenerator()..init(params);
    final pair = keyGenerator.generateKeyPair();

    return pc.AsymmetricKeyPair<pc.RSAPublicKey, pc.RSAPrivateKey>(
      pair.publicKey as pc.RSAPublicKey,
      pair.privateKey as pc.RSAPrivateKey,
    );
  }

  // 🔐 RSA ENCRYPT (UTF-8 + OAEP SHA-256)
  Uint8List rsaEncrypt(String text) {
    final encryptor = pc.OAEPEncoding.withSHA256(pc.RSAEngine())
      ..init(
        true,
        pc.PublicKeyParameter<pc.RSAPublicKey>(keyPair.publicKey),
      );

    return encryptor.process(Uint8List.fromList(utf8.encode(text)));
  }

  // 🔓 RSA DECRYPT
  String rsaDecrypt(Uint8List cipherText) {
    final decryptor = pc.OAEPEncoding.withSHA256(pc.RSAEngine())
      ..init(
        false,
        pc.PrivateKeyParameter<pc.RSAPrivateKey>(keyPair.privateKey),
      );

    final decryptedBytes = decryptor.process(cipherText);
    return utf8.decode(decryptedBytes);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text("RSA Encryption Demo"),
        centerTitle: true,
      ),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          children: [
            TextField(
              controller: controller,
              decoration: const InputDecoration(
                labelText: "Enter Text",
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 20),

            // ENCRYPT
            ElevatedButton(
              onPressed: () {
                encryptedBytes = rsaEncrypt(controller.text);
                setState(() {
                  encryptedText = base64Encode(encryptedBytes!);
                  decryptedText = "";
                });
              },
              child: const Text("Encrypt"),
            ),

            const SizedBox(height: 10),

            // DECRYPT
            ElevatedButton(
              onPressed: encryptedBytes == null
                  ? null
                  : () {
                final bytes = base64Decode(encryptedText);
                final result = rsaDecrypt(bytes);
                setState(() {
                  decryptedText = result;
                });
              },
              child: const Text("Decrypt"),
            ),

            const SizedBox(height: 20),

            const Text("Encrypted Text (Base64):"),
            SelectableText(
              encryptedText,
              style: const TextStyle(fontSize: 12),
            ),

            const SizedBox(height: 10),

            const Text("Decrypted Text:"),
            Text(
              decryptedText,
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.bold,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
