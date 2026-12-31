namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public sealed partial class DigitallySigned {
	private readonly SignatureAndHashAlgorithm algorithm;

	private readonly byte[] signature;

	public DigitallySigned(SignatureAndHashAlgorithm algorithm, byte[] signature) {
		if (signature == null) {
			throw new System.ArgumentException("'signature' cannot be null");
		}
		this.algorithm = algorithm;
		this.signature = signature;
	}

	/// <returns>a <see cref="SignatureAndHashAlgorithm"/> (or null before TLS 1.2).</returns>
	public SignatureAndHashAlgorithm Algorithm {
		get {
			return algorithm;
		}
	}

	public byte[] Signature {
		get {
			return signature;
		}
	}

	/// <summary>Encode this <see cref="DigitallySigned"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		if (algorithm != null) {
			algorithm.Encode(output_);
		}
		TlsUtilities.WriteOpaque16(signature, output_);
	}

	/// <summary>Parse a <see cref="DigitallySigned"/> from an <c>InputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="DigitallySigned"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static DigitallySigned Parse(ITlsContext context, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		SignatureAndHashAlgorithm algorithm = null;
		if (TlsUtilities.IsTlsV12(context)) {
			algorithm = SignatureAndHashAlgorithm.Parse(input_);
			if (SignatureAlgorithm.anonymous == algorithm.Signature) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		}
		byte[] signature = TlsUtilities.ReadOpaque16(input_);
		return new DigitallySigned(algorithm, signature);
	}
}
