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

	/// <returns>the algorithm (a signature scheme)</returns>
	/// <seealso cref="SignatureScheme"/>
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

	/// <summary>Encode this <see cref="CertificateVerify"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint16(algorithm, output_);
		TlsUtilities.WriteOpaque16(signature, output_);
	}

	/// <summary>Parse a <see cref="CertificateVerify"/> from an <c>InputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="CertificateVerify"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static CertificateVerify Parse(ITlsContext context, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (!TlsUtilities.IsTlsV13(context)) {
			throw new System.InvalidOperationException();
		}
		int algorithm = TlsUtilities.ReadUint16(input_);
		byte[] signature = TlsUtilities.ReadOpaque16(input_);
		return new CertificateVerify(algorithm, signature);
	}
}
