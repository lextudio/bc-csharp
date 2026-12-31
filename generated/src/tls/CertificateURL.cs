namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class CertificateUrl {
	protected short type;

	protected Vector<object> urlAndHashList;

	/// <param name="type">see <see cref="CertChainType"/> for valid constants.</param>
	/// <param name="urlAndHashList">a <c>Vector</c> of <see cref="UrlAndHash"/>.</param>
	public CertificateUrl(short type, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.UrlAndHash> urlAndHashList) {
		Vector<object> urlAndHashList_ = Org.BouncyCastle.Sharpen.NetCollections.From(urlAndHashList, (Vector<object>)null);
		if (!CertChainType.IsValid(type)) {
			throw new System.ArgumentException("'type' is not a valid CertChainType value");
		}
		if (urlAndHashList_ == null || urlAndHashList_.IsEmpty()) {
			throw new System.ArgumentException("'urlAndHashList' must have length > 0");
		}
		if (type == CertChainType.pkipath && urlAndHashList_.Size() != 1) {
			throw new System.ArgumentException("'urlAndHashList' must contain exactly one entry when type is " + CertChainType.GetText(type));
		}
		this.type = type;
		this.urlAndHashList = urlAndHashList_;
	}

	/// <returns><see cref="CertChainType"/></returns>
	public virtual short Type {
		get {
			return type;
		}
	}

	/// <returns>a <c>Vector</c> of <see cref="UrlAndHash"/></returns>
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.UrlAndHash> UrlAndHashList {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.UrlAndHash>(urlAndHashList);
		}
	}

	/// <summary>Encode this <see cref="CertificateUrl"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(this.type, output_);
		CertificateUrl.ListBuffer16 buf = new CertificateUrl.ListBuffer16();
		for (int i = 0; i < this.urlAndHashList.Size(); ++i) {
			UrlAndHash urlAndHash = (UrlAndHash)this.urlAndHashList.ElementAt(i);
			urlAndHash.Encode(buf);
		}
		buf.EncodeTo(output_);
	}

	/// <summary>Parse a <see cref="CertificateUrl"/> from an <c>InputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="CertificateUrl"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static CertificateUrl Parse(ITlsContext context, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short type = TlsUtilities.ReadUint8(input_);
		if (!CertChainType.IsValid(type)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int totalLength = TlsUtilities.ReadUint16(input_);
		if (totalLength < 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		byte[] urlAndHashListData = TlsUtilities.ReadFully(totalLength, input_);
		ByteArrayInputStream buf = new ByteArrayInputStream(urlAndHashListData);
		Vector<object> url_and_hash_list = new Vector<object>();
		while (buf.Available() > 0) {
			UrlAndHash url_and_hash = UrlAndHash.Parse(context, buf);
			url_and_hash_list.AddElement(url_and_hash);
		}
		if (type == CertChainType.pkipath && url_and_hash_list.Size() != 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return new CertificateUrl(type, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.UrlAndHash>(url_and_hash_list));
	}

	// TODO Could be more generally useful
	internal partial class ListBuffer16 : ByteArrayOutputStream {
		internal ListBuffer16() {
			// Reserve space for length
			TlsUtilities.WriteUint16(0, this);
		}

		internal virtual void EncodeTo(System.IO.Stream output) {
			OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
			// Patch actual length back in
			int length = count - 2;
			TlsUtilities.CheckUint16(length);
			TlsUtilities.WriteUint16(length, buf, 0);
			output_.Write(buf, 0, count);
			buf = null;
		}
	}
}
