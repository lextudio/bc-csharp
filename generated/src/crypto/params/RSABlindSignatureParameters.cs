namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Sha384Digest = Org.BouncyCastle.Crypto.Digests.Sha384Digest;

/*
 * Variant parameters for the RSA Blind Signature Scheme with Appendix (RSABSSA)
 * defined in RFC 9474. Each variant fixes a content digest, an EMSA-PSS salt
 * length, and whether the message-preparation step is identity or randomised
 * (32-byte prefix per RFC 9474 sec. 4.1). The four named variants from RFC 9474
 * sec. 5 are exposed as constants; SHA-384 with MGF1(SHA-384) is the only hash
 * profile named by the RFC.
 * <p>
 * The randomised variants are RECOMMENDED by RFC 9474 sec. 5; the deterministic
 * variants are useful for interop with callers that must derive the prepared
 * message from {@code msg} alone.
 */
public sealed partial class RsaBlindSignatureParameters {
	/*
	 * Length in bytes of the random prefix prepended to {@code msg} by
	 * {@code PrepareRandomize} (RFC 9474 sec. 4.1).
	 */
	public const int RANDOMIZED_PREFIX_LEN = 32;

	/*
	 * RSABSSA-SHA384-PSS-Randomized — SHA-384, 48-byte salt, 32-byte random
	 * prefix. RECOMMENDED by RFC 9474 sec. 5.
	 */
	public static readonly RsaBlindSignatureParameters RSABSSA_SHA384_PSS_RANDOMIZED = new RsaBlindSignatureParameters("RSABSSA-SHA384-PSS-Randomized", 48, true);

	/*
	 * RSABSSA-SHA384-PSSZERO-Randomized — SHA-384, empty salt, 32-byte random
	 * prefix. RECOMMENDED by RFC 9474 sec. 5; the empty salt makes the signature
	 * deterministic given a fixed prepared message, while the prefix preserves
	 * blindness.
	 */
	public static readonly RsaBlindSignatureParameters RSABSSA_SHA384_PSSZERO_RANDOMIZED = new RsaBlindSignatureParameters("RSABSSA-SHA384-PSSZERO-Randomized", 0, true);

	/*
	 * RSABSSA-SHA384-PSS-Deterministic — SHA-384, 48-byte salt, identity
	 * preparation. Use only when the caller has another source of message
	 * unlinkability; see RFC 9474 sec. 7.3.
	 */
	public static readonly RsaBlindSignatureParameters RSABSSA_SHA384_PSS_DETERMINISTIC = new RsaBlindSignatureParameters("RSABSSA-SHA384-PSS-Deterministic", 48, false);

	/*
	 * RSABSSA-SHA384-PSSZERO-Deterministic — SHA-384, empty salt, identity
	 * preparation. RFC 9474 sec. 5 warns this combination yields fully
	 * deterministic signatures; use only when the caller actively wants that.
	 */
	public static readonly RsaBlindSignatureParameters RSABSSA_SHA384_PSSZERO_DETERMINISTIC = new RsaBlindSignatureParameters("RSABSSA-SHA384-PSSZERO-Deterministic", 0, false);

	private readonly string name;

	private readonly int saltLength;

	private readonly bool randomized;

	private RsaBlindSignatureParameters(string name, int saltLength, bool randomized) {
		this.name = name;
		this.saltLength = saltLength;
		this.randomized = randomized;
	}

	/*
	 * Return the RFC 9474 sec. 5 variant name (e.g. {@code RSABSSA-SHA384-PSS-Randomized}).
	 */
	public string GetName() {
		return name;
	}

	/*
	 * Return the EMSA-PSS salt length, in bytes.
	 */
	public int GetSaltLength() {
		return saltLength;
	}

	/*
	 * Return true if the {@code Prepare} step prepends a fresh 32-byte random
	 * prefix (RFC 9474 sec. 4.1 — PrepareRandomize); false if {@code Prepare}
	 * is the identity (RFC 9474 sec. 4.1 — PrepareIdentity).
	 */
	public bool IsRandomized() {
		return randomized;
	}

	/*
	 * Return a fresh {@link Digest} instance for the variant's content hash
	 * (SHA-384 for every variant defined in RFC 9474 sec. 5).
	 */
	public IDigest CreateDigest() {
		return new Sha384Digest();
	}
}
