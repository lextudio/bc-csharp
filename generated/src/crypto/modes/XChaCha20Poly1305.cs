namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using IMac = Org.BouncyCastle.Crypto.IMac;
using Poly1305 = Org.BouncyCastle.Crypto.Macs.Poly1305;
using XChaCha20Engine = Org.BouncyCastle.Crypto.Engines.XChaCha20Engine;

/// <summary>
/// XChaCha20-Poly1305 AEAD construction as described in
/// draft-irtf-cfrg-xchacha-03 sec. 2.4.
/// </summary>
/// <remarks>
/// Identical to <see cref="ChaCha20Poly1305"/> except that the underlying stream
/// cipher is <see cref="XChaCha20Engine"/> (192 bit nonce instead of 96 bit). The
/// extended nonce makes random-nonce strategies safe at scale: with a 192
/// bit nonce, collisions remain negligibly likely up to 2^80 messages per
/// key, removing the per-key counter / deterministic-nonce constraint that
/// standard ChaCha20-Poly1305 imposes.
/// </remarks>
public partial class XChaCha20Poly1305 : ChaCha20Poly1305 {
	public XChaCha20Poly1305() : this(new Poly1305()) {
	}

	public XChaCha20Poly1305(IMac poly1305) : base(poly1305, new XChaCha20Engine(), 24) {
	}

	public override string AlgorithmName {
		get {
			return "XChaCha20Poly1305";
		}
	}
}
