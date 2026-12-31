namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using DigitallySigned = Org.BouncyCastle.Tls.DigitallySigned;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using ITls13Verifier = Org.BouncyCastle.Tls.Crypto.ITls13Verifier;
using ITlsStreamVerifier = Org.BouncyCastle.Tls.Crypto.ITlsStreamVerifier;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;
using ITlsVerifier = Org.BouncyCastle.Tls.Crypto.ITlsVerifier;

public sealed partial class LegacyTls13Verifier : ITlsVerifier {
	private readonly int signatureScheme;

	private readonly ITls13Verifier tls13Verifier;

	public LegacyTls13Verifier(int signatureScheme, ITls13Verifier tls13Verifier) {
		if (!TlsUtilities.IsValidUint16(signatureScheme)) {
			throw new System.ArgumentException("'signatureScheme'");
		}
		if (tls13Verifier == null) {
			throw new System.ArgumentNullException(null, "'tls13Verifier' cannot be null");
		}
		this.signatureScheme = signatureScheme;
		this.tls13Verifier = tls13Verifier;
	}

	internal sealed class TlsStreamVerifier_1 : ITlsStreamVerifier {
		internal TlsStreamVerifier_1(LegacyTls13Verifier outer_, byte[] val_signature) {
			this.outer_ = outer_;
			this.val_signature = val_signature;
		}

		public OutputStream OutputStream {
			get {
				return outer_.tls13Verifier.OutputStream;
			}
		}

		public bool IsVerified {
			get {
				return outer_.tls13Verifier.VerifySignature(val_signature);
			}
		}

		internal readonly byte[] val_signature;

		internal readonly LegacyTls13Verifier outer_;
	}

	public ITlsStreamVerifier GetStreamVerifier(DigitallySigned digitallySigned) {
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
