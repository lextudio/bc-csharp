namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>RFC 5246 7.4.1.4.1</summary>
public partial class SignatureAndHashAlgorithm {
	public static readonly SignatureAndHashAlgorithm ecdsa_brainpoolP256r1tls13_sha256 = Create(SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256);

	public static readonly SignatureAndHashAlgorithm ecdsa_brainpoolP384r1tls13_sha384 = Create(SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384);

	public static readonly SignatureAndHashAlgorithm ecdsa_brainpoolP512r1tls13_sha512 = Create(SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512);

	public static readonly SignatureAndHashAlgorithm ed25519 = Create(SignatureScheme.ed25519);

	public static readonly SignatureAndHashAlgorithm ed448 = Create(SignatureScheme.ed448);

	public static readonly SignatureAndHashAlgorithm gostr34102012_256 = Create(HashAlgorithm.Intrinsic, SignatureAlgorithm.gostr34102012_256);

	public static readonly SignatureAndHashAlgorithm gostr34102012_512 = Create(HashAlgorithm.Intrinsic, SignatureAlgorithm.gostr34102012_512);

	public static readonly SignatureAndHashAlgorithm mldsa44 = Create(SignatureScheme.mldsa44);

	public static readonly SignatureAndHashAlgorithm mldsa65 = Create(SignatureScheme.mldsa65);

	public static readonly SignatureAndHashAlgorithm mldsa87 = Create(SignatureScheme.mldsa87);

	public static readonly SignatureAndHashAlgorithm rsa_pss_rsae_sha256 = Create(SignatureScheme.rsa_pss_rsae_sha256);

	public static readonly SignatureAndHashAlgorithm rsa_pss_rsae_sha384 = Create(SignatureScheme.rsa_pss_rsae_sha384);

	public static readonly SignatureAndHashAlgorithm rsa_pss_rsae_sha512 = Create(SignatureScheme.rsa_pss_rsae_sha512);

	public static readonly SignatureAndHashAlgorithm rsa_pss_pss_sha256 = Create(SignatureScheme.rsa_pss_pss_sha256);

	public static readonly SignatureAndHashAlgorithm rsa_pss_pss_sha384 = Create(SignatureScheme.rsa_pss_pss_sha384);

	public static readonly SignatureAndHashAlgorithm rsa_pss_pss_sha512 = Create(SignatureScheme.rsa_pss_pss_sha512);

	public static readonly SignatureAndHashAlgorithm slhdsa_sha2_128s = Create(SignatureScheme.DRAFT_slhdsa_sha2_128s);

	public static readonly SignatureAndHashAlgorithm slhdsa_sha2_128f = Create(SignatureScheme.DRAFT_slhdsa_sha2_128f);

	public static readonly SignatureAndHashAlgorithm slhdsa_sha2_192s = Create(SignatureScheme.DRAFT_slhdsa_sha2_192s);

	public static readonly SignatureAndHashAlgorithm slhdsa_sha2_192f = Create(SignatureScheme.DRAFT_slhdsa_sha2_192f);

	public static readonly SignatureAndHashAlgorithm slhdsa_sha2_256s = Create(SignatureScheme.DRAFT_slhdsa_sha2_256s);

	public static readonly SignatureAndHashAlgorithm slhdsa_sha2_256f = Create(SignatureScheme.DRAFT_slhdsa_sha2_256f);

	public static readonly SignatureAndHashAlgorithm slhdsa_shake_128s = Create(SignatureScheme.DRAFT_slhdsa_shake_128s);

	public static readonly SignatureAndHashAlgorithm slhdsa_shake_128f = Create(SignatureScheme.DRAFT_slhdsa_shake_128f);

	public static readonly SignatureAndHashAlgorithm slhdsa_shake_192s = Create(SignatureScheme.DRAFT_slhdsa_shake_192s);

	public static readonly SignatureAndHashAlgorithm slhdsa_shake_192f = Create(SignatureScheme.DRAFT_slhdsa_shake_192f);

	public static readonly SignatureAndHashAlgorithm slhdsa_shake_256s = Create(SignatureScheme.DRAFT_slhdsa_shake_256s);

	public static readonly SignatureAndHashAlgorithm slhdsa_shake_256f = Create(SignatureScheme.DRAFT_slhdsa_shake_256f);

	public static readonly SignatureAndHashAlgorithm sm2sig_sm3 = Create(SignatureScheme.sm2sig_sm3);

	public static SignatureAndHashAlgorithm GetInstance(short hashAlgorithm, short signatureAlgorithm) {
		switch (hashAlgorithm) {
		case HashAlgorithm.Intrinsic:
			return GetInstanceIntrinsic(signatureAlgorithm);
		default:
			return Create(hashAlgorithm, signatureAlgorithm);
		}
	}

	private static SignatureAndHashAlgorithm GetInstanceIntrinsic(short signatureAlgorithm) {
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.ed25519:
			return ed25519;
		case SignatureAlgorithm.ed448:
			return ed448;
		case SignatureAlgorithm.gostr34102012_256:
			return gostr34102012_256;
		case SignatureAlgorithm.gostr34102012_512:
			return gostr34102012_512;
		case SignatureAlgorithm.rsa_pss_rsae_sha256:
			return rsa_pss_rsae_sha256;
		case SignatureAlgorithm.rsa_pss_rsae_sha384:
			return rsa_pss_rsae_sha384;
		case SignatureAlgorithm.rsa_pss_rsae_sha512:
			return rsa_pss_rsae_sha512;
		case SignatureAlgorithm.rsa_pss_pss_sha256:
			return rsa_pss_pss_sha256;
		case SignatureAlgorithm.rsa_pss_pss_sha384:
			return rsa_pss_pss_sha384;
		case SignatureAlgorithm.rsa_pss_pss_sha512:
			return rsa_pss_pss_sha512;
		case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
			return ecdsa_brainpoolP256r1tls13_sha256;
		case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
			return ecdsa_brainpoolP384r1tls13_sha384;
		case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
			return ecdsa_brainpoolP512r1tls13_sha512;
		default:
			return Create(HashAlgorithm.Intrinsic, signatureAlgorithm);
		}
	}

	private static SignatureAndHashAlgorithm Create(int signatureScheme) {
		short hashAlgorithm = SignatureScheme.GetHashAlgorithm(signatureScheme);
		short signatureAlgorithm = SignatureScheme.GetSignatureAlgorithm(signatureScheme);
		return Create(hashAlgorithm, signatureAlgorithm);
	}

	private static SignatureAndHashAlgorithm Create(short hashAlgorithm, short signatureAlgorithm) {
		return new SignatureAndHashAlgorithm(hashAlgorithm, signatureAlgorithm);
	}

	protected readonly short hash;

	protected readonly short signature;

	/// <param name="hash"><see cref="HashAlgorithm"/></param>
	/// <param name="signature"><see cref="SignatureAlgorithm"/></param>
	public SignatureAndHashAlgorithm(short hash, short signature) {
		/*
		 * TODO]tls] The TlsUtils methods are inlined here to avoid circular static initialization
		 * b/w these classes. We should refactor parts of TlsUtils into separate classes. e.g. the
		 * TLS low-level encoding methods, and/or the SigAndHash registry and methods.
		 */
		//        if (!TlsUtils.isValidUint8(hash))
		if ((hash & 0xFF) != hash) {
			throw new System.ArgumentException("'hash' should be a uint8");
		}
		//        if (!TlsUtils.isValidUint8(signature))
		if ((signature & 0xFF) != signature) {
			throw new System.ArgumentException("'signature' should be a uint8");
		}
		this.hash = hash;
		this.signature = signature;
	}

	/// <returns><see cref="HashAlgorithm"/></returns>
	public virtual short Hash {
		get {
			return hash;
		}
	}

	/// <returns><see cref="SignatureAlgorithm"/></returns>
	public virtual short Signature {
		get {
			return signature;
		}
	}

	/// <summary>Encode this <see cref="SignatureAndHashAlgorithm"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(Hash, output_);
		TlsUtilities.WriteUint8(Signature, output_);
	}

	/// <summary>Parse a <see cref="SignatureAndHashAlgorithm"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="SignatureAndHashAlgorithm"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static SignatureAndHashAlgorithm Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short hash = TlsUtilities.ReadUint8(input_);
		short signature = TlsUtilities.ReadUint8(input_);
		return GetInstance(hash, signature);
	}

	public override bool Equals(object obj) {
		if (!(obj is SignatureAndHashAlgorithm)) {
			return false;
		}
		SignatureAndHashAlgorithm other = (SignatureAndHashAlgorithm)obj;
		return other.Hash == Hash && other.Signature == Signature;
	}

	public override int GetHashCode() {
		return (Hash << 16) | Signature;
	}

	public override string ToString() {
		return "{" + HashAlgorithm.GetText(hash) + "," + SignatureAlgorithm.GetText(signature) + "}";
	}
}
