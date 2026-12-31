namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <code>
///     DVCSResponse ::= CHOICE
///     {
///         dvCertInfo         DVCSCertInfo ,
///         dvErrorNote        [0] DVCSErrorNotice
///     }
/// </code>
/// </summary>
public partial class DvcsResponse : Asn1Encodable, IAsn1Choice {
	private DvcsCertInfo dvCertInfo;

	private DvcsErrorNotice dvErrorNote;

	public DvcsResponse(DvcsCertInfo dvCertInfo) {
		this.dvCertInfo = dvCertInfo;
	}

	public DvcsResponse(DvcsErrorNotice dvErrorNote) {
		this.dvErrorNote = dvErrorNote;
	}

	public static DvcsResponse GetInstance(object obj) {
		if (obj == null || obj is DvcsResponse) {
			return (DvcsResponse)obj;
		}
		else {
			if (obj is byte[]) {
				try {
					return GetInstance(Asn1Object.FromByteArray((byte[])obj));
				}
				catch (System.IO.IOException e) {
					throw Exceptions.IllegalArgumentException("failed to construct sequence from byte[]", e);
				}
			}
			if (obj is Asn1Sequence) {
				DvcsCertInfo dvCertInfo = DvcsCertInfo.GetInstance(obj);
				return new DvcsResponse(dvCertInfo);
			}
			if (obj is Asn1TaggedObject) {
				Asn1TaggedObject t = Asn1TaggedObject.GetInstance(obj);
				DvcsErrorNotice dvErrorNote = DvcsErrorNotice.GetInstance(t, false);
				return new DvcsResponse(dvErrorNote);
			}
		}
		throw new System.ArgumentException("Couldn't convert from object to DVCSResponse: " + obj.GetType().GetName());
	}

	public static DvcsResponse GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public virtual DvcsCertInfo CertInfo {
		get {
			return dvCertInfo;
		}
	}

	public virtual DvcsErrorNotice ErrorNotice {
		get {
			return dvErrorNote;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (dvCertInfo != null) {
			return dvCertInfo.ToAsn1Object();
		}
		else {
			return new DerTaggedObject(false, 0, dvErrorNote);
		}
	}

	public override string ToString() {
		if (dvCertInfo != null) {
			return "DVCSResponse {\ndvCertInfo: " + dvCertInfo.ToString() + "}\n";
		}
		else {
			return "DVCSResponse {\ndvErrorNote: " + dvErrorNote.ToString() + "}\n";
		}
	}
}
