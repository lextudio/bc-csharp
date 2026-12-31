namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Null = Org.BouncyCastle.Asn1.Asn1Null;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class SignaturePolicyIdentifier : Asn1Encodable {
	private global::Org.BouncyCastle.Asn1.Esf.SignaturePolicyId signaturePolicyId;

	private bool isSignaturePolicyImplied;

	public static SignaturePolicyIdentifier GetInstance(object obj) {
		if (obj is SignaturePolicyIdentifier) {
			return (SignaturePolicyIdentifier)obj;
		}
		else if (obj is Asn1Null || Asn1Encodable.HasEncodedTagValue(obj, IBerTags.NULL)) {
			return new SignaturePolicyIdentifier();
		}
		else if (obj != null) {
			return new SignaturePolicyIdentifier(global::Org.BouncyCastle.Asn1.Esf.SignaturePolicyId.GetInstance(obj));
		}
		return null;
	}

	public SignaturePolicyIdentifier() {
		this.isSignaturePolicyImplied = true;
	}

	public SignaturePolicyIdentifier(global::Org.BouncyCastle.Asn1.Esf.SignaturePolicyId signaturePolicyId) {
		this.signaturePolicyId = signaturePolicyId;
		this.isSignaturePolicyImplied = false;
	}

	public virtual global::Org.BouncyCastle.Asn1.Esf.SignaturePolicyId SignaturePolicyId {
		get {
			return signaturePolicyId;
		}
	}

	public virtual bool IsSignaturePolicyImplied {
		get {
			return isSignaturePolicyImplied;
		}
	}

	/// <summary>
	/// <code>
	/// SignaturePolicyIdentifier ::= CHOICE{
	///     SignaturePolicyId         SignaturePolicyId,
	///     SignaturePolicyImplied    SignaturePolicyImplied }
	///
	/// SignaturePolicyImplied ::= NULL
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		if (isSignaturePolicyImplied) {
			return DerNull.Instance;
		}
		else {
			return signaturePolicyId.ToAsn1Object();
		}
	}
}
