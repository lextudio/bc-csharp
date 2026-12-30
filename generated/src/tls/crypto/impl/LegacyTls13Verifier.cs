namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using DigitallySigned = Org.BouncyCastle.Tls.DigitallySigned;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using Tls13Verifier = Org.BouncyCastle.Tls.Crypto.Tls13Verifier;
using TlsStreamVerifier = Org.BouncyCastle.Tls.Crypto.TlsStreamVerifier;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;
using TlsVerifier = Org.BouncyCastle.Tls.Crypto.TlsVerifier;

public sealed partial class LegacyTls13Verifier : TlsVerifier {
	private readonly int signatureScheme;

	private readonly Tls13Verifier tls13Verifier;

	public LegacyTls13Verifier(int signatureScheme, Tls13Verifier tls13Verifier) {
		if (!TlsUtilities.IsValidUint16(signatureScheme)) {
			throw new System.ArgumentException("'signatureScheme'");
		}
		if (tls13Verifier == null) {
			throw new System.ArgumentNullException(null, "'tls13Verifier' cannot be null");
		}
		this.signatureScheme = signatureScheme;
		this.tls13Verifier = tls13Verifier;
	}

	internal sealed class TlsStreamVerifier_1 : TlsStreamVerifier {
		internal TlsStreamVerifier_1(LegacyTls13Verifier outer_, byte[] val_signature) {
			this.outer_ = outer_;
			this.val_signature = val_signature;
		}

		public OutputStream GetOutputStream() {
			return outer_.tls13Verifier.GetOutputStream();
		}

		public bool IsVerified() {
			return outer_.tls13Verifier.VerifySignature(val_signature);
		}

		internal readonly byte[] val_signature;

		internal readonly LegacyTls13Verifier outer_;
	}

	public TlsStreamVerifier GetStreamVerifier(DigitallySigned digitallySigned) {
		SignatureAndHashAlgorithm algorithm = digitallySigned.Algorithm;
		if (algorithm == null || SignatureScheme.From(algorithm) != signatureScheme) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		byte[] signature = digitallySigned.Signature;
		return new TlsStreamVerifier_1(this, signature);
	}

	public bool VerifyRawSignature(DigitallySigned digitallySigned, byte[] hash) {
		throw new System.NotSupportedException();
	}
}
