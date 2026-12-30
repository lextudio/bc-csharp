namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;

public partial class CertificateEntry {
	protected readonly TlsCertificate certificate;

	protected readonly Hashtable<object, object> extensions;

	public CertificateEntry(TlsCertificate certificate, System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		if (null == certificate) {
			throw new System.ArgumentNullException(null, "'certificate' cannot be null");
		}
		this.certificate = certificate;
		this.extensions = extensions_;
	}

	public virtual TlsCertificate Certificate {
		get {
			return certificate;
		}
	}

	public virtual System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> Extensions {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions);
		}
	}
}
