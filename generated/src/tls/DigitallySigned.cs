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

	/*
	 * @return a {@link SignatureAndHashAlgorithm} (or null before TLS 1.2).
	 */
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

	/*
	 * Encode this {@link DigitallySigned} to an {@link OutputStream}.
	 *
	 * @param output
	 *            the {@link OutputStream} to encode to.
	 * @throws IOException
	 */
	public void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		if (algorithm != null) {
			algorithm.Encode(output_);
		}
		TlsUtilities.WriteOpaque16(signature, output_);
	}

	/*
	 * Parse a {@link DigitallySigned} from an {@link InputStream}.
	 *
	 * @param context
	 *            the {@link TlsContext} of the current connection.
	 * @param input
	 *            the {@link InputStream} to parse from.
	 * @return a {@link DigitallySigned} object.
	 * @throws IOException
	 */
	public static DigitallySigned Parse(TlsContext context, System.IO.Stream input) {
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
