namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using PublicKeyEncSessionPacket = Org.BouncyCastle.Bcpg.PublicKeyEncSessionPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using X25519PublicBcpgKey = Org.BouncyCastle.Bcpg.X25519PublicBcpgKey;
using X448PublicBcpgKey = Org.BouncyCastle.Bcpg.X448PublicBcpgKey;

public abstract partial class AbstractPublicKeyDataDecryptorFactory : IPublicKeyDataDecryptorFactory {
	public byte[] RecoverSessionData(PublicKeyEncSessionPacket pkesk, InputStreamPacket encData) {
		byte[] sessionData = RecoverSessionData(((int)pkesk.Algorithm), pkesk.EncSessionKey, pkesk.Version);
		return PrependSKAlgorithmToSessionData(pkesk, encData, sessionData);
	}

	public virtual byte[] RecoverSessionData(int keyAlgorithm, byte[][] secKeyData) {
		return RecoverSessionData(keyAlgorithm, secKeyData, PublicKeyEncSessionPacket.Version3);
	}

	protected virtual byte[] PrependSKAlgorithmToSessionData(PublicKeyEncSessionPacket pkesk, InputStreamPacket encData, byte[] decryptedSessionData) {
		// V6 PKESK packets do not include the session key algorithm, so source it from the SEIPD2 instead
		if (!ContainsSKAlg(pkesk.Version)) {
			if (!(encData is SymmetricEncIntegrityPacket) || ((SymmetricEncIntegrityPacket)encData).Version != SymmetricEncIntegrityPacket.Version2) {
				throw new PgpException("v6 PKESK packet MUST precede v2 SEIPD packet");
			}
			SymmetricEncIntegrityPacket seipd2 = (SymmetricEncIntegrityPacket)encData;
			return Arrays.Prepend(decryptedSessionData, (byte)(seipd2.CipherAlgorithm & 0xff));
		}
		else {
			switch (((int)pkesk.Algorithm)) {
			case IPublicKeyAlgorithmTags.X25519:
				// X25519 does not encrypt SK algorithm
				return Arrays.Prepend(decryptedSessionData, pkesk.EncSessionKey[0][X25519PublicBcpgKey.Length + 1]);
			case IPublicKeyAlgorithmTags.X448:
				// X448 does not encrypt SK algorithm
				return Arrays.Prepend(decryptedSessionData, pkesk.EncSessionKey[0][X448PublicBcpgKey.Length + 1]);
			case IPublicKeyAlgorithmTags.Mlkem768X25519:
			case IPublicKeyAlgorithmTags.Mlkem1024X448:
				// the ML-KEM composites (RFC 9980 sec. 4.3.1) do not encrypt the SK algorithm either
				return Arrays.Prepend(decryptedSessionData, pkesk.EncSessionKey[0][Rfc9980Utils.GetV3SymmetricAlgorithmOffset(((int)pkesk.Algorithm))]);
			default:
				// others already prepended session key algorithm to session key
				return decryptedSessionData;
			}
		}
	}

	protected virtual bool ContainsSKAlg(int pkeskVersion) {
		return pkeskVersion != PublicKeyEncSessionPacket.Version6;
	}

	protected static void CheckRange(int pLen, byte[] enc) {
		if (pLen > enc.Length) {
			throw new PgpException("encoded length out of range");
		}
	}

	/// <summary>
	/// Parse the algorithm-specific encrypted-session-key field of an X25519 or X448 PKESK packet
	/// into the sender's ephemeral public key and the wrapped session key, applying all length
	/// checks. Shared so every decryptor factory applies exactly the same checks.
	/// </summary>
	/// <param name="enc">the PKESK's encrypted session key data</param>
	/// <param name="pLen">length in octets of the ephemeral public key (32 for X25519, 56 for X448)</param>
	/// <param name="containsSKAlg">whether the packet version carries the symmetric-key algorithm octet (v3)</param>
	/// <returns>a two-element array of the ephemeral public key and the wrapped session key</returns>
	/// <exception cref="PgpException">if the data is shorter than its declared lengths require</exception>
	protected static byte[][] ParseXDHEncSessionKey(byte[] enc, int pLen, bool containsSKAlg) {
		// ephemeral key (32 / 56 octets)
		byte[] ephemeralKey = Arrays.CopyOf(enc, pLen);
		// size of following fields
		CheckRange(pLen + 1, enc);
		int size = enc[pLen] & 0xff;
		CheckRange(pLen + 1 + size, enc);
		if (containsSKAlg && size < 1) {
			// a v3 PKESK's size octet covers the symmetric algorithm octet plus the wrapped key, so a
			// declared size of zero leaves no room for it - guard before the length arithmetic underflows
			throw new PgpException("encoded length out of range");
		}
		// encrypted session key
		int sesKeyLen = size - (containsSKAlg ? 1 : 0);
		int sesKeyOff = pLen + 1 + (containsSKAlg ? 1 : 0);
		return new byte[][] { ephemeralKey, Arrays.CopyOfRange(enc, sesKeyOff, sesKeyOff + sesKeyLen) };
	}

	/// <summary>
	/// Parse the encrypted-session-key field of an ECDH (RFC 6637) PKESK packet into the sender's
	/// MPI-encoded ephemeral point and the wrapped session key, applying all length checks. Shared
	/// so every decryptor factory applies exactly the same checks.
	/// </summary>
	/// <param name="enc">the PKESK's encrypted session key data</param>
	/// <returns>a two-element array of the encoded ephemeral point and the wrapped session key</returns>
	/// <exception cref="PgpException">if the data is shorter than its declared lengths require</exception>
	protected static byte[][] ParseECDHEncSessionKey(byte[] enc) {
		// the two length octets themselves
		CheckRange(2, enc);
		int pLen = ((((enc[0] & 0xff) << 8) + (enc[1] & 0xff)) + 7) / 8;
		CheckRange(2 + pLen + 1, enc);
		byte[] pEnc = new byte[pLen];
		JavaSystem.Arraycopy(enc, 2, pEnc, 0, pLen);
		int keyLen = enc[pLen + 2] & 0xff;
		CheckRange(2 + pLen + 1 + keyLen, enc);
		byte[] keyEnc = new byte[keyLen];
		JavaSystem.Arraycopy(enc, 2 + pLen + 1, keyEnc, 0, keyLen);
		return new byte[][] { pEnc, keyEnc };
	}

	public abstract byte[] RecoverSessionData(int a0, byte[][] a1, int a2);

	public abstract IPgpDataDecryptor CreateDataDecryptor(bool a0, int a1, byte[] a2);

	public abstract IPgpDataDecryptor CreateDataDecryptor(AeadEncDataPacket a0, PgpSessionKey a1);

	public abstract IPgpDataDecryptor CreateDataDecryptor(SymmetricEncIntegrityPacket a0, PgpSessionKey a1);
}
