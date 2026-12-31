namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;

public partial class AuthenticatedSafe : Asn1Encodable {
	private ContentInfo[] info;

	private bool isBer = true;

	private AuthenticatedSafe(Asn1Sequence seq) {
		info = new ContentInfo[seq.Count];
		for (int i = 0; i != info.Length; i++) {
			info[i] = global::Org.BouncyCastle.Asn1.Pkcs.ContentInfo.GetInstance(seq.GetObjectAt(i));
		}
		isBer = seq is BerSequence;
	}

	public AuthenticatedSafe(ContentInfo[] info) {
		this.info = Copy(info);
	}

	public static AuthenticatedSafe GetInstance(object o) {
		if (o is AuthenticatedSafe) {
			return (AuthenticatedSafe)o;
		}
		if (o != null) {
			return new AuthenticatedSafe(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual ContentInfo[] ContentInfo {
		get {
			return Copy(info);
		}
	}

	private ContentInfo[] Copy(ContentInfo[] infos) {
		ContentInfo[] tmp = new ContentInfo[infos.Length];
		JavaSystem.Arraycopy(infos, 0, tmp, 0, tmp.Length);
		return tmp;
	}

	public override Asn1Object ToAsn1Object() {
		if (isBer) {
			return new BerSequence(info);
		}
		else {
			return new DLSequence(info);
		}
	}
}
