namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Operator;

using Org.BouncyCastle.Sharpen;
using AbstractPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.AbstractPublicKeyDataDecryptorFactory;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using ECDHPublicBcpgKey = Org.BouncyCastle.Bcpg.ECDHPublicBcpgKey;
using EdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.EdECObjectIdentifiers;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpPad = Org.BouncyCastle.Bcpg.OpenPgp.PgpPad;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using Rfc6637Utilities = Org.BouncyCastle.Bcpg.OpenPgp.Rfc6637Utilities;
using X25519PublicBcpgKey = Org.BouncyCastle.Bcpg.X25519PublicBcpgKey;
using X448PublicBcpgKey = Org.BouncyCastle.Bcpg.X448PublicBcpgKey;

/*
 * Base class for a {@link PublicKeyDataDecryptorFactory} whose private key material is held outside
 * the OpenPGP key - typically on a hardware token - as described by
 * <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">OpenPGP External Secret
 * Keys</a> and signalled by {@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_EXTERNAL}.
 * <p>
 * The session-key recovery flow - packet parsing, length checking, the RFC 6637 KDF and the RFC 9580
 * HKDF/key-unwrap sequencing - lives here, expressed entirely over byte arrays, so it is tied to no
 * crypto stack. A subclass binds the primitive operations: the raw private-key operation (an RSA or
 * ElGamal decryption, or an ECDH / X25519 / X448 agreement, routed to wherever the key is held) and
 * the two symmetric primitives (HKDF and key unwrap), plus the {@link PGPDataDecryptor} creation the
 * {@link PublicKeyDataDecryptorFactory} interface requires.
 * <p>
 * The JCA/JCE binding is built by
 * {@code org.bouncycastle.openpgp.api.operator.jcajce.JceExternalPublicKeyDataDecryptorFactoryBuilder}.
 * On the lightweight side {@code org.bouncycastle.openpgp.api.operator.bc.BcExternalPublicKeyDataDecryptorFactory}
 * predates this class and inherits the equivalent flow from
 * {@code org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory} instead; the packet
 * parsing is shared with both through {@link AbstractPublicKeyDataDecryptorFactory}'s parse methods.
 */
public abstract partial class AbstractExternalPublicKeyDataDecryptorFactory : AbstractPublicKeyDataDecryptorFactory {
	private readonly PgpPublicKey pubKey;

	private readonly IKeyFingerPrintCalculator fingerPrintCalculator;

	private readonly IPgpDigestCalculatorProvider digestCalculatorProvider;

	/*
	 * Base constructor.
	 *
	 * @param pubKey the public half of the key being decrypted for
	 * @param fingerPrintCalculator calculator for the key fingerprint carried in the RFC 6637 user
	 *        keying material
	 * @param digestCalculatorProvider source of the digest the RFC 6637 KDF runs on
	 */
	protected AbstractExternalPublicKeyDataDecryptorFactory(PgpPublicKey pubKey, IKeyFingerPrintCalculator fingerPrintCalculator, IPgpDigestCalculatorProvider digestCalculatorProvider) {
		this.pubKey = pubKey;
		this.fingerPrintCalculator = fingerPrintCalculator;
		this.digestCalculatorProvider = digestCalculatorProvider;
	}

	/*
	 * Return the public half of the key this factory decrypts for.
	 *
	 * @return public key
	 */
	protected virtual PgpPublicKey GetPublicKey() {
		return pubKey;
	}

	public override byte[] RecoverSessionData(int keyAlgorithm, byte[][] secKeyData, int pkeskVersion) {
		try {
			if (keyAlgorithm == IPublicKeyAlgorithmTags.X25519) {
				return RecoverXDHSessionData(secKeyData, pkeskVersion, X25519PublicBcpgKey.Length, IHashAlgorithmTags.SHA256, ISymmetricKeyAlgorithmTags.AES_128, "OpenPGP X25519", false);
			}
			else if (keyAlgorithm == IPublicKeyAlgorithmTags.X448) {
				return RecoverXDHSessionData(secKeyData, pkeskVersion, X448PublicBcpgKey.Length, IHashAlgorithmTags.SHA512, ISymmetricKeyAlgorithmTags.AES_256, "OpenPGP X448", true);
			}
			else if (keyAlgorithm == IPublicKeyAlgorithmTags.ECDH) {
				return RecoverECDHSessionData(secKeyData);
			}
			else if (keyAlgorithm == IPublicKeyAlgorithmTags.RSA_ENCRYPT || keyAlgorithm == IPublicKeyAlgorithmTags.RSA_GENERAL) {
				return DecryptRSA(keyAlgorithm, Arrays.CopyOfRange(secKeyData[0], 2, secKeyData[0].Length));
			}
			else {
				return DecryptElGamal(keyAlgorithm, secKeyData);
			}
		}
		catch (System.IO.IOException e) {
			throw new PgpException("exception creating user keying material: " + e.Message, e);
		}
	}

	private byte[] RecoverXDHSessionData(byte[][] secKeyData, int pkeskVersion, int pLen, int hashAlgorithm, int kekAlgorithm, string hkdfInfo, bool x448) {
		byte[][] ephemeralKeyAndKeyEnc = AbstractPublicKeyDataDecryptorFactory.ParseXDHEncSessionKey(secKeyData[0], pLen, ContainsSKAlg(pkeskVersion));
		byte[] ephemeralKey = ephemeralKeyAndKeyEnc[0];
		byte[] keyEnc = ephemeralKeyAndKeyEnc[1];
		byte[] secret = x448 ? AgreeX448(ephemeralKey) : AgreeX25519(ephemeralKey);
		byte[] hkdfOut = GenerateHKDFBytes(hashAlgorithm, Arrays.Concatenate(ephemeralKey, pubKey.PublicKeyPacket.Key.GetEncoded(), secret), hkdfInfo, GetKeyLen(kekAlgorithm));
		return UnwrapSessionData(keyEnc, ISymmetricKeyAlgorithmTags.AES_128, hkdfOut);
	}

	private byte[] RecoverECDHSessionData(byte[][] secKeyData) {
		byte[][] pEncAndKeyEnc = AbstractPublicKeyDataDecryptorFactory.ParseECDHEncSessionKey(secKeyData[0]);
		byte[] pEnc = pEncAndKeyEnc[0];
		byte[] keyEnc = pEncAndKeyEnc[1];
		PublicKeyPacket pubKeyPacket = pubKey.PublicKeyPacket;
		ECDHPublicBcpgKey ecPubKey = (ECDHPublicBcpgKey)pubKeyPacket.Key;
		byte[] secret;
		// XDH
		if (ecPubKey.CurveOid.Equals(CryptlibObjectIdentifiers.curvey25519)) {
			if (pEnc.Length != 1 + X25519PublicBcpgKey.Length || 0x40 != pEnc[0]) {
				throw new System.ArgumentException("Invalid Curve25519 public key");
			}
			// skip the 0x40 header byte.
			secret = AgreeX25519(Arrays.CopyOfRange(pEnc, 1, pEnc.Length));
		}
		else if (ecPubKey.CurveOid.Equals(EdECObjectIdentifiers.id_X448)) {
			if (pEnc.Length != 1 + X448PublicBcpgKey.Length || 0x40 != pEnc[0]) {
				throw new System.ArgumentException("Invalid Curve448 public key");
			}
			// skip the 0x40 header byte.
			secret = AgreeX448(Arrays.CopyOfRange(pEnc, 1, pEnc.Length));
		}
		else {
			secret = AgreeECDH(ecPubKey, pEnc);
		}
		int hashAlgorithm = (sbyte)ecPubKey.HashAlgorithm;
		int symmetricKeyAlgorithm = (sbyte)ecPubKey.SymmetricKeyAlgorithm;
		byte[] userKeyingMaterial = Rfc6637Utilities.CreateUserKeyingMaterial(pubKeyPacket, fingerPrintCalculator);
		byte[] key = Rfc6637KDF(digestCalculatorProvider.Get(hashAlgorithm), symmetricKeyAlgorithm, secret, userKeyingMaterial);
		byte[] unwrapped = UnwrapSessionData(keyEnc, symmetricKeyAlgorithm, key);
		return PgpPad.UnpadSessionData(unwrapped);
	}

	// RFC 6637 - Section 7
	//   MB = Hash ( 00 || 00 || 00 || 01 || ZB || Param );
	//   return oBits leftmost bits of MB.
	private static byte[] Rfc6637KDF(IPgpDigestCalculator digCalc, int keyAlgorithm, byte[] secret, byte[] userKeyingMaterial) {
		try {
			OutputStream dOut = digCalc.GetOutputStream();
			dOut.Write(0x00);
			dOut.Write(0x00);
			dOut.Write(0x00);
			dOut.Write(0x01);
			dOut.Write(secret);
			dOut.Write(userKeyingMaterial);
			byte[] digest = digCalc.GetDigest();
			byte[] key = new byte[GetKeyLen(keyAlgorithm)];
			JavaSystem.Arraycopy(digest, 0, key, 0, key.Length);
			return key;
		}
		catch (System.IO.IOException e) {
			throw new PgpException("Exception performing KDF: " + e.Message, e);
		}
	}

	private static int GetKeyLen(int algID) {
		switch (algID) {
		case ISymmetricKeyAlgorithmTags.AES_128:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_128:
			return 16;
		case ISymmetricKeyAlgorithmTags.AES_192:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_192:
			return 24;
		case ISymmetricKeyAlgorithmTags.AES_256:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_256:
			return 32;
		default:
			throw new PgpException("unknown symmetric algorithm ID: " + algID);
		}
	}

	/*
	 * Perform RSA decryption of an encrypted session key.
	 *
	 * @param keyAlgorithm public key algorithm
	 * @param sessionKey encrypted session key, with the MPI length octets already removed
	 * @return decrypted session key
	 * @throws PGPException if the session key cannot be decrypted
	 */
	protected abstract byte[] DecryptRSA(int keyAlgorithm, byte[] sessionKey);

	/*
	 * Perform ElGamal decryption of an encrypted session key.
	 *
	 * @param keyAlgorithm public key algorithm
	 * @param secKeyData encrypted session key data
	 * @return decrypted session key
	 * @throws PGPException if the session key cannot be decrypted
	 */
	protected abstract byte[] DecryptElGamal(int keyAlgorithm, byte[][] secKeyData);

	/*
	 * Perform an ECDH agreement against the sender's ephemeral point and return the shared secret.
	 *
	 * @param pubKey our ECDH public key
	 * @param ephemeralKeyBytes the sender's encoded ephemeral point
	 * @return shared secret
	 * @throws PGPException if the agreement cannot be performed
	 */
	protected abstract byte[] AgreeECDH(ECDHPublicBcpgKey pubKey, byte[] ephemeralKeyBytes);

	/*
	 * Perform an X25519 agreement against the sender's ephemeral key and return the shared secret.
	 *
	 * @param ephemeralKey the sender's ephemeral X25519 public key (32 octets, no header byte)
	 * @return shared secret
	 * @throws PGPException if the agreement cannot be performed
	 */
	protected abstract byte[] AgreeX25519(byte[] ephemeralKey);

	/*
	 * Perform an X448 agreement against the sender's ephemeral key and return the shared secret.
	 *
	 * @param ephemeralKey the sender's ephemeral X448 public key (56 octets, no header byte)
	 * @return shared secret
	 * @throws PGPException if the agreement cannot be performed
	 */
	protected abstract byte[] AgreeX448(byte[] ephemeralKey);

	/*
	 * Derive key material with HKDF as RFC 9580 sections 5.1.6 and 5.1.7 prescribe for the X25519
	 * and X448 encrypted session keys: no salt, the given info string, output truncated to keyLen.
	 *
	 * @param hashAlgorithm the hash algorithm underlying the HKDF (SHA256 or SHA512)
	 * @param ikm input keying material
	 * @param info the HKDF info string ("OpenPGP X25519" / "OpenPGP X448")
	 * @param keyLen number of octets of output keying material
	 * @return derived key material
	 * @throws PGPException if the derivation cannot be performed
	 */
	protected abstract byte[] GenerateHKDFBytes(int hashAlgorithm, byte[] ikm, string info, int keyLen);

	/*
	 * Unwrap a wrapped (RFC 3394) session key.
	 *
	 * @param keyEnc the wrapped session key
	 * @param symmetricKeyAlgorithm the wrapping algorithm
	 * @param key the key-encryption key
	 * @return the unwrapped session key
	 * @throws PGPException if the session key cannot be unwrapped
	 */
	protected abstract byte[] UnwrapSessionData(byte[] keyEnc, int symmetricKeyAlgorithm, byte[] key);
}
