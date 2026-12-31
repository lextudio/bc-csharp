namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// Abstract base for HPKE Key Encapsulation Mechanisms per
/// <see href="https://www.rfc-editor.org/rfc/rfc9180.html#section-4">RFC 9180 &amp;sect;4</see>.
/// </summary>
/// <remarks>
/// <para>
/// Concrete subclass <see cref="Dhkem"/> implements the five DHKEM variants registered
/// by RFC 9180 (P-256/P-384/P-521/X25519/X448); <see cref="MLKem"/> and <see cref="XWingKem"/>
/// implement the post-quantum ML-KEM (draft-connolly-cfrg-hpke-mlkem) and hybrid
/// X-Wing (draft-connolly-cfrg-xwing-kem) KEMs. Other external implementations
/// can be plugged in by subclassing this class and passing the
/// instance to the <c>HPKE(mode, kemId, kdfId, aeadId, KEM, encSize)</c>
/// constructor; the framework only requires:
/// </para><list type="bullet">
///   <item><description><c>Encap</c> / <c>Decap</c> — the basic KEM encapsulate /
///       decapsulate pair returning <c>[enc, sharedSecret]</c>.</description></item>
///   <item><description><c>Encap(pkR, kpE)</c> — a sender-supplied-ephemeral variant
///       used by the OHTTP test vectors and any deterministic KAT.</description></item>
///   <item><description><c>AuthEncap</c> / <c>AuthDecap</c> — the authenticated variant
///       used by <c>mode_auth</c> / <c>mode_auth_psk</c>.</description></item>
///   <item><description><c>GeneratePrivateKey</c> / <c>DeriveKeyPair(ikm)</c> — fresh
///       and deterministic key generation respectively.</description></item>
///   <item><description><c>SerializePublicKey</c> / <c>DeserializePublicKey</c> /
///       <c>SerializePrivateKey</c> / <c>DeserializePrivateKey</c> — the
///       KEM-specific wire encoding.</description></item>
///   <item><description><c>getEncryptionSize</c> — the byte-length of the <c>enc</c>
///       output, used by the facade to allocate space.</description></item>
/// </list>
/// </remarks>
public abstract partial class Kem {
	// Key Generation
	public abstract AsymmetricCipherKeyPair GeneratePrivateKey();

	public abstract AsymmetricCipherKeyPair DeriveKeyPair(byte[] ikm);

	// Encapsulates a shared secret for a given public key and returns the encapsulated key and shared secret.
	protected internal abstract byte[][] Encap(AsymmetricKeyParameter recipientPublicKey);

	protected internal abstract byte[][] Encap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpE);

	protected internal abstract byte[][] AuthEncap(AsymmetricKeyParameter pkR, AsymmetricCipherKeyPair kpS);

	// Deterministic encapsulation from caller-supplied randomness (the "ier"/"eseed" value of
	// ML-KEM / X-Wing HPKE test vectors). Only supported by KEMs without an ephemeral key pair.
	internal virtual byte[][] Encap(AsymmetricKeyParameter pkR, byte[] ier) {
		throw new System.NotSupportedException("KEM does not support encapsulation from raw randomness");
	}

	// Decapsulates the given encapsulated key using the recipient's key pair and returns the shared secret.
	protected internal abstract byte[] Decap(byte[] encapsulatedKey, AsymmetricCipherKeyPair recipientKeyPair);

	protected internal abstract byte[] AuthDecap(byte[] enc, AsymmetricCipherKeyPair kpR, AsymmetricKeyParameter pkS);

	// Serialization
	public abstract byte[] SerializePublicKey(AsymmetricKeyParameter publicKey);

	public abstract byte[] SerializePrivateKey(AsymmetricKeyParameter key);

	// Deserialization
	public abstract AsymmetricKeyParameter DeserializePublicKey(byte[] encodedPublicKey);

	public abstract AsymmetricCipherKeyPair DeserializePrivateKey(byte[] skEncoded, byte[] pkEncoded);

	internal abstract int GetEncryptionSize();

	/// <summary>
	/// The single-stage LabeledDerive of draft-ietf-hpke-hpke sec. 4.4 with the SHAKE256 KDF of
	/// draft-ietf-hpke-pq sec. 5, as used by the DeriveKeyPair functions of the ML-KEM and hybrid KEMs:
	/// SHAKE256(ikm || "HPKE-v1" || "KEM" || kem_id || len(label) || label || L || context, L).
	/// </summary>
	internal static byte[] LabeledDeriveSHAKE256(short kemId, byte[] ikm, string label, byte[] context, int L) {
		byte[] labelBytes = Strings.ToByteArray(label);
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(ikm, 0, ikm.Length);
		byte[] prefix = Strings.ToByteArray("HPKE-v1KEM");
		shake.BlockUpdate(prefix, 0, prefix.Length);
		shake.Update((byte)(kemId >>> 8));
		shake.Update((byte)kemId);
		shake.Update((byte)(labelBytes.Length >>> 8));
		shake.Update((byte)labelBytes.Length);
		shake.BlockUpdate(labelBytes, 0, labelBytes.Length);
		shake.Update((byte)(L >>> 8));
		shake.Update((byte)L);
		if (context != null) {
			shake.BlockUpdate(context, 0, context.Length);
		}
		byte[] @out = new byte[L];
		shake.OutputFinal(@out, 0, L);
		return @out;
	}
}
