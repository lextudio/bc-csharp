namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>RFC 6066 5.</summary>
public partial class UrlAndHash {
	protected string url;

	protected byte[] sha1Hash;

	public UrlAndHash(string url, byte[] sha1Hash) {
		if (TlsUtilities.IsNullOrEmpty(url) || url.Length >= (1 << 16)) {
			throw new System.ArgumentException("'url' must have length from 1 to (2^16 - 1)");
		}
		if (sha1Hash != null && sha1Hash.Length != 20) {
			throw new System.ArgumentException("'sha1Hash' must have length == 20, if present");
		}
		this.url = url;
		this.sha1Hash = sha1Hash;
	}

	public virtual string Url {
		get {
			return url;
		}
	}

	public virtual byte[] Sha1Hash {
		get {
			return sha1Hash;
		}
	}

	/// <summary>Encode this <see cref="UrlAndHash"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		byte[] urlEncoding = Strings.ToByteArray(this.url);
		TlsUtilities.WriteOpaque16(urlEncoding, output_);
		if (this.sha1Hash == null) {
			TlsUtilities.WriteUint8(0, output_);
		}
		else {
			TlsUtilities.WriteUint8(1, output_);
			output_.Write(this.sha1Hash);
		}
	}

	/// <summary>Parse a <see cref="UrlAndHash"/> from an <c>InputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="UrlAndHash"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static UrlAndHash Parse(ITlsContext context, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		byte[] urlEncoding = TlsUtilities.ReadOpaque16(input_, 1);
		string url = Strings.FromByteArray(urlEncoding);
		byte[] sha1Hash = null;
		short padding = TlsUtilities.ReadUint8(input_);
		switch (padding) {
		case 0:
			if (TlsUtilities.IsTlsV12(context)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			break;
		case 1:
			sha1Hash = TlsUtilities.ReadFully(20, input_);
			break;
		default:
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return new UrlAndHash(url, sha1Hash);
	}
}
