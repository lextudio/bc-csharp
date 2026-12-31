namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// The XOF of the HQC specification (2026-10-12, Section 3.1): XOF.Init(seed) absorbs the seed into
/// SHAKE256 and XOF.GetBytes squeezes. Earlier specifications appended a fixed domain byte (0x01) to
/// every seed; the current one does not, and the only domain separation left on the XOF is the
/// parameter set's k appended to seedKEM when the KEM key is expanded, see
/// <c>HQCEngine.expandSecretKey</c>.
/// </summary>
internal partial class Shake256RandomGenerator {
	private readonly ShakeDigest m_digest = new ShakeDigest(256, CryptoServicePurpose.Internal);

	/// <summary>XOF.Init(seed).</summary>
	internal Shake256RandomGenerator(byte[] seed, int off, int len) {
		m_digest.BlockUpdate(seed, off, len);
	}

	/// <summary>XOF.Init(seed || domain), the KEM seed expansion's parameter-set binding.</summary>
	internal Shake256RandomGenerator(byte[] seed, int off, int len, byte domain) {
		m_digest.BlockUpdate(seed, off, len);
		m_digest.Update(domain);
	}

	/// <summary>Re-initialise as XOF.Init(seed), discarding any state.</summary>
	internal virtual void Init(byte[] seed, int off, int len) {
		m_digest.Reset();
		m_digest.BlockUpdate(seed, off, len);
	}

	internal virtual void NextBytes(byte[] bytes) {
		m_digest.Output(bytes, 0, bytes.Length);
	}

	internal virtual void NextBytes(byte[] output, int off, int len) {
		m_digest.Output(output, off, len);
	}

	/// <summary>
	/// XOF.GetBytes: a plain squeeze of exactly <c>outLen</c> bytes. The earlier reference code
	/// squeezed in 8-byte units and discarded the tail of the last unit; the 2026-10-12 reference
	/// code squeezes exactly what it uses, so a short read no longer skips bytes of the stream.
	/// </summary>
	internal virtual void XofGetBytes(byte[] output, int outLen) {
		m_digest.Output(output, 0, outLen);
	}
}
