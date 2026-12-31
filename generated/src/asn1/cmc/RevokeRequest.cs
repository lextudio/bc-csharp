namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CrlReason = Org.BouncyCastle.Asn1.X509.CrlReason;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// <code>
/// RevokeRequest ::= SEQUENCE {
///     issuerName            Name,
///     serialNumber          INTEGER,
///     reason                CRLReason,
///     invalidityDate         GeneralizedTime OPTIONAL,
///     passphrase            OCTET STRING OPTIONAL,
///     comment               UTF8String OPTIONAL }
/// </code>
/// </summary>
public partial class RevokeRequest : Asn1Encodable {
	private readonly X500Name name;

	private readonly DerInteger serialNumber;

	private readonly CrlReason reason;

	private Asn1GeneralizedTime invalidityDate;

	private Asn1OctetString passphrase;

	private Asn1utf8String comment;

	public RevokeRequest(X500Name name, DerInteger serialNumber, CrlReason reason, Asn1GeneralizedTime invalidityDate, Asn1OctetString passphrase, Asn1utf8String comment) {
		this.name = name;
		this.serialNumber = serialNumber;
		this.reason = reason;
		this.invalidityDate = invalidityDate;
		this.passphrase = passphrase;
		this.comment = comment;
	}

	private RevokeRequest(Asn1Sequence seq) {
		if (seq.Count < 3 || seq.Count > 6) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.name = X500Name.GetInstance(seq.GetObjectAt(0));
		this.serialNumber = DerInteger.GetInstance(seq.GetObjectAt(1));
		this.reason = CrlReason.GetInstance(seq.GetObjectAt(2));
		int index = 3;
		if (seq.Count > index && seq.GetObjectAt(index).ToAsn1Object() is Asn1GeneralizedTime) {
			this.invalidityDate = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(index++));
		}
		if (seq.Count > index && seq.GetObjectAt(index).ToAsn1Object() is Asn1OctetString) {
			this.passphrase = Asn1OctetString.GetInstance(seq.GetObjectAt(index++));
		}
		if (seq.Count > index && seq.GetObjectAt(index).ToAsn1Object() is Asn1utf8String) {
			this.comment = Asn1utf8String.GetInstance(seq.GetObjectAt(index++));
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("incorrect sequence size");
		}
	}

	public static RevokeRequest GetInstance(object o) {
		if (o is RevokeRequest) {
			return (RevokeRequest)o;
		}
		if (o != null) {
			return new RevokeRequest(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual X500Name Name {
		get {
			return name;
		}
	}

	public virtual BigInteger SerialNumber {
		get {
			return serialNumber.Value;
		}
	}

	public virtual CrlReason Reason {
		get {
			return reason;
		}
	}

	public virtual Asn1GeneralizedTime InvalidityDate {
		get {
			return invalidityDate;
		}
		set {
			this.invalidityDate = value;
		}
	}

	public virtual Asn1OctetString Passphrase {
		get {
			return passphrase;
		}
		set {
			this.passphrase = value;
		}
	}

	/// <remarks>Deprecated. Use <see cref="RevokeRequest.CommentUTF8"/> instead.</remarks>
	public virtual DerUtf8String Comment {
		get {
			return null == comment || comment is DerUtf8String ? (DerUtf8String)comment : new DerUtf8String(comment.String);
		}
	}

	public virtual Asn1utf8String CommentUTF8 {
		get {
			return comment;
		}
	}

	public virtual void SetComment(Asn1utf8String comment) {
		this.comment = comment;
	}

	public virtual byte[] PassPhrase {
		get {
			if (passphrase != null) {
				return Arrays.Clone(passphrase.Octets);
			}
			return null;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		v.Add(name);
		v.Add(serialNumber);
		v.Add(reason);
		if (invalidityDate != null) {
			v.Add(invalidityDate);
		}
		if (passphrase != null) {
			v.Add(passphrase);
		}
		if (comment != null) {
			v.Add(comment);
		}
		return new DerSequence(v);
	}
}
