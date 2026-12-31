namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Null = Org.BouncyCastle.Asn1.Asn1Null;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// The method used to retrieve a related certificate, as defined by
/// draft-ietf-lamps-certdiscovery-04 (A Mechanism for X.509 Certificate Discovery).
/// </summary>
/// <remarks>
/// <code>
///     CertDiscoveryMethod ::= CHOICE {
///         byUri          IA5String,
///         byInclusion    Certificate,
///         byLocalPolicy  NULL,
///         byOther        [0] INSTANCE OF OTHER-DISCOVERY-METHOD
///     }
///
///     OTHER-DISCOVERY-METHOD ::= TYPE-IDENTIFIER
/// </code>
///
/// The module is defined with EXPLICIT TAGS, so <c>byOther</c> is an explicitly
/// tagged SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY DEFINED BY type-id },
/// the same shape as an X.509 <see cref="OtherName"/>.
/// <para>
/// <c>byUri</c> carries the URI from which the Referenced Certificate may be
/// retrieved, <c>byInclusion</c> embeds the Referenced Certificate directly,
/// <c>byLocalPolicy</c> signals that the relying party is expected to resolve
/// it through local configuration, and <c>byOther</c> carries a method defined
/// outside the draft, identified by its type-id.
/// </para>
/// </remarks>
public partial class CertDiscoveryMethod : Asn1Encodable, IAsn1Choice {
	/// <summary>Alternative index for <c>byUri</c>.</summary>
	public const int byUri = 0;

	/// <summary>Alternative index for <c>byInclusion</c>.</summary>
	public const int byInclusion = 1;

	/// <summary>Alternative index for <c>byLocalPolicy</c>.</summary>
	public const int byLocalPolicy = 2;

	/// <summary>Alternative index for <c>byOther</c> (carried on the wire under context tag [0]).</summary>
	public const int byOther = 3;

	private const int BY_OTHER_TAG = 0;

	private readonly int type;

	private readonly Asn1Encodable value;

	/// <summary>Create a <c>byUri</c> discovery method carrying the supplied URI.</summary>
	public static CertDiscoveryMethod ByUri(string uri) {
		return new CertDiscoveryMethod(byUri, new DerIA5String(uri));
	}

	/// <summary>
	/// Create a <c>byInclusion</c> discovery method embedding the supplied
	/// certificate directly.
	/// </summary>
	public static CertDiscoveryMethod ByInclusion(X509CertificateStructure certificate) {
		return new CertDiscoveryMethod(byInclusion, certificate);
	}

	/// <summary>
	/// Create a <c>byLocalPolicy</c> discovery method (the wire form is
	/// ASN.1 NULL; the relying party resolves the certificate through local
	/// configuration).
	/// </summary>
	public static CertDiscoveryMethod ByLocalPolicy() {
		return new CertDiscoveryMethod(byLocalPolicy, DerNull.Instance);
	}

	/// <summary>
	/// Create a <c>byOther</c> discovery method, an instance of the
	/// OTHER-DISCOVERY-METHOD information object class.
	/// </summary>
	/// <param name="methodType">the type-id identifying the method.</param>
	/// <param name="methodValue">the value associated with that type-id.</param>
	public static CertDiscoveryMethod ByOther(DerObjectIdentifier methodType, Asn1Encodable methodValue) {
		if (methodType == null) {
			throw new System.ArgumentNullException(null, "'methodType' cannot be null");
		}
		if (methodValue == null) {
			throw new System.ArgumentNullException(null, "'methodValue' cannot be null");
		}
		return new CertDiscoveryMethod(byOther, new OtherName(methodType, methodValue));
	}

	private CertDiscoveryMethod(int type, Asn1Encodable value) {
		this.type = type;
		this.value = value;
	}

	public static CertDiscoveryMethod GetInstance(object obj) {
		if (obj == null || obj is CertDiscoveryMethod) {
			return (CertDiscoveryMethod)obj;
		}
		Asn1Object prim;
		if (obj is Asn1Encodable) {
			prim = ((Asn1Encodable)obj).ToAsn1Object();
		}
		else if (obj is byte[]) {
			try {
				prim = Asn1Object.FromByteArray((byte[])obj);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to parse CertDiscoveryMethod: " + e.Message, e);
			}
		}
		else {
			throw new System.ArgumentException("unknown object in factory: " + obj.GetType().GetName());
		}
		if (prim is Asn1ia5String) {
			return new CertDiscoveryMethod(byUri, prim);
		}
		if (prim is Asn1Sequence) {
			return new CertDiscoveryMethod(byInclusion, X509CertificateStructure.GetInstance(prim));
		}
		if (prim is Asn1Null) {
			return new CertDiscoveryMethod(byLocalPolicy, DerNull.Instance);
		}
		if (prim is Asn1TaggedObject) {
			Asn1TaggedObject tagged = (Asn1TaggedObject)prim;
			if (tagged.HasContextTag(BY_OTHER_TAG)) {
				return new CertDiscoveryMethod(byOther, OtherName.GetInstance(Asn1Sequence.GetInstance(tagged, true)));
			}
			throw new System.ArgumentException("unknown tag in CertDiscoveryMethod: " + tagged.TagNo);
		}
		throw new System.ArgumentException("unknown object in CertDiscoveryMethod: " + prim.GetType().GetName());
	}

	/// <summary>
	/// Return one of <see cref="CertDiscoveryMethod.byUri"/>, <see cref="CertDiscoveryMethod.byInclusion"/>, <see cref="CertDiscoveryMethod.byLocalPolicy"/>,
	/// <see cref="CertDiscoveryMethod.byOther"/>.
	/// </summary>
	public virtual int GetType() {
		return type;
	}

	/// <summary>
	/// Return the URI carried by a <c>byUri</c> method, or <c>null</c> for
	/// the other alternatives.
	/// </summary>
	public virtual string Uri {
		get {
			return type == byUri ? ((Asn1ia5String)value).String : null;
		}
	}

	/// <summary>
	/// Return the certificate carried by a <c>byInclusion</c> method, or
	/// <c>null</c> for the other alternatives.
	/// </summary>
	public virtual X509CertificateStructure Certificate {
		get {
			return type == byInclusion ? (X509CertificateStructure)value : null;
		}
	}

	/// <summary>
	/// Return the type-id of a <c>byOther</c> method, or <c>null</c> for the
	/// other alternatives.
	/// </summary>
	public virtual DerObjectIdentifier OtherMethodType {
		get {
			return type == byOther ? ((OtherName)value).TypeID : null;
		}
	}

	/// <summary>
	/// Return the value of a <c>byOther</c> method, or <c>null</c> for the
	/// other alternatives.
	/// </summary>
	public virtual Asn1Encodable OtherMethodValue {
		get {
			return type == byOther ? ((OtherName)value).Value : null;
		}
	}

	public override Asn1Object ToAsn1Object() {
		switch (type) {
		case byUri:
		case byInclusion:
			return value.ToAsn1Object();
		case byLocalPolicy:
			return DerNull.Instance;
		case byOther:
			return new DerTaggedObject(true, BY_OTHER_TAG, value);
		default:
			throw new System.InvalidOperationException("invalid CertDiscoveryMethod type: " + type);
		}
	}
}
