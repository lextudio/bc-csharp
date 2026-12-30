namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public sealed partial class CertificateVerify {
	private readonly int algorithm;

	private readonly byte[] signature;

	public CertificateVerify(int algorithm, byte[] signature) {
		if (!TlsUtilities.IsValidUint16(algorithm)) {
			throw new System.ArgumentException("'algorithm'");
		}
		if (signature == null) {
			throw new System.ArgumentNullException(null, "'signature' cannot be null");
		}
		this.algorithm = algorithm;
		this.signature = signature;
	}

	/*
	 * @return the algorithm (a signature scheme)
	 * @see SignatureScheme
	 */
	public int Algorithm {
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
	 * Encode this {@link CertificateVerify} to an {@link OutputStream}.
	 *
	 * @param output
	 *            the {@link OutputStream} to encode to.
	 * @throws IOException
	 */
	public void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint16(algorithm, output_);
		TlsUtilities.WriteOpaque16(signature, output_);
	}

	/*
	 * Parse a {@link CertificateVerify} from an {@link InputStream}.
	 *
	 * @param context
	 *            the {@link TlsContext} of the current connection.
	 * @param input
	 *            the {@link InputStream} to parse from.
	 * @return a {@link CertificateVerify} object.
	 * @throws IOException
	 */
	public static CertificateVerify Parse(TlsContext context, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (!TlsUtilities.IsTlsV13(context)) {
			throw new System.InvalidOperationException();
		}
		int algorithm = TlsUtilities.ReadUint16(input_);
		byte[] signature = TlsUtilities.ReadOpaque16(input_);
		return new CertificateVerify(algorithm, signature);
	}
}
