namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Sha384Digest = Org.BouncyCastle.Crypto.Digests.Sha384Digest;

/// <summary>
/// Variant parameters for the RSA Blind Signature Scheme with Appendix (RSABSSA)
/// defined in RFC 9474. Each variant fixes a content digest, an EMSA-PSS salt
/// length, and whether the message-preparation step is identity or randomised
/// (32-byte prefix per RFC 9474 sec. 4.1). The four named variants from RFC 9474
/// sec. 5 are exposed as constants; SHA-384 with MGF1(SHA-384) is the only hash
/// profile named by the RFC.
/// </summary>
/// <remarks>
/// The randomised variants are RECOMMENDED by RFC 9474 sec. 5; the deterministic
/// variants are useful for interop with callers that must derive the prepared
/// message from <c>msg</c> alone.
/// </remarks>
public sealed partial class RsaBlindSignatureParameters {
	/// <summary>
	/// Length in bytes of the random prefix prepended to <c>msg</c> by
	/// <c>PrepareRandomize</c> (RFC 9474 sec. 4.1).
	/// </summary>
	public const int RandomizedPrefixLen = 32;

	/// <summary>
	/// RSABSSA-SHA384-PSS-Randomized — SHA-384, 48-byte salt, 32-byte random
	/// prefix. RECOMMENDED by RFC 9474 sec. 5.
	/// </summary>
	public static readonly RsaBlindSignatureParameters RsabssaSha384PssRandomized = new RsaBlindSignatureParameters("RSABSSA-SHA384-PSS-Randomized", 48, true);

	/// <summary>
	/// RSABSSA-SHA384-PSSZERO-Randomized — SHA-384, empty salt, 32-byte random
	/// prefix. RECOMMENDED by RFC 9474 sec. 5; the empty salt makes the signature
	/// deterministic given a fixed prepared message, while the prefix preserves
	/// blindness.
	/// </summary>
	public static readonly RsaBlindSignatureParameters RsabssaSha384PsszeroRandomized = new RsaBlindSignatureParameters("RSABSSA-SHA384-PSSZERO-Randomized", 0, true);

	/// <summary>
	/// RSABSSA-SHA384-PSS-Deterministic — SHA-384, 48-byte salt, identity
	/// preparation. Use only when the caller has another source of message
	/// unlinkability; see RFC 9474 sec. 7.3.
	/// </summary>
	public static readonly RsaBlindSignatureParameters RsabssaSha384PssDeterministic = new RsaBlindSignatureParameters("RSABSSA-SHA384-PSS-Deterministic", 48, false);

	/// <summary>
	/// RSABSSA-SHA384-PSSZERO-Deterministic — SHA-384, empty salt, identity
	/// preparation. RFC 9474 sec. 5 warns this combination yields fully
	/// deterministic signatures; use only when the caller actively wants that.
	/// </summary>
	public static readonly RsaBlindSignatureParameters RsabssaSha384PsszeroDeterministic = new RsaBlindSignatureParameters("RSABSSA-SHA384-PSSZERO-Deterministic", 0, false);

	private readonly string name;

	private readonly int saltLength;

	private readonly bool randomized;

	private RsaBlindSignatureParameters(string name, int saltLength, bool randomized) {
		this.name = name;
		this.saltLength = saltLength;
		this.randomized = randomized;
	}

	/// <summary>Return the RFC 9474 sec. 5 variant name (e.g. <c>RSABSSA-SHA384-PSS-Randomized</c>).</summary>
	public string Name {
		get {
			return name;
		}
	}

	/// <summary>Return the EMSA-PSS salt length, in bytes.</summary>
	public int SaltLength {
		get {
			return saltLength;
		}
	}

	/// <summary>
	/// Return true if the <c>Prepare</c> step prepends a fresh 32-byte random
	/// prefix (RFC 9474 sec. 4.1 — PrepareRandomize); false if <c>Prepare</c>
	/// is the identity (RFC 9474 sec. 4.1 — PrepareIdentity).
	/// </summary>
	public bool IsRandomized {
		get {
			return randomized;
		}
	}

	/// <summary>
	/// Return a fresh <see cref="IDigest"/> instance for the variant's content hash
	/// (SHA-384 for every variant defined in RFC 9474 sec. 5).
	/// </summary>
	public IDigest CreateDigest() {
		return new Sha384Digest();
	}
}
