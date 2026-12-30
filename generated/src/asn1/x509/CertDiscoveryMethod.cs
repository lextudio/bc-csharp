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

/*
 * The method used to retrieve a related certificate, as defined by
 * draft-ietf-lamps-certdiscovery-04 (A Mechanism for X.509 Certificate Discovery).
 *
 * <pre>
 *     CertDiscoveryMethod ::= CHOICE {
 *         byUri          IA5String,
 *         byInclusion    Certificate,
 *         byLocalPolicy  NULL,
 *         byOther        [0] INSTANCE OF OTHER-DISCOVERY-METHOD
 *     }
 *
 *     OTHER-DISCOVERY-METHOD ::= TYPE-IDENTIFIER
 * </pre>
 *
 * The module is defined with EXPLICIT TAGS, so {@code byOther} is an explicitly
 * tagged SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY DEFINED BY type-id },
 * the same shape as an X.509 {@link OtherName}.
 * <p>
 * {@code byUri} carries the URI from which the Referenced Certificate may be
 * retrieved, {@code byInclusion} embeds the Referenced Certificate directly,
 * {@code byLocalPolicy} signals that the relying party is expected to resolve
 * it through local configuration, and {@code byOther} carries a method defined
 * outside the draft, identified by its type-id.
 * </p>
 */
public partial class CertDiscoveryMethod : Asn1Encodable, IAsn1Choice {
	/* Alternative index for {@code byUri}. */
	public const int byUri = 0;

	/* Alternative index for {@code byInclusion}. */
	public const int byInclusion = 1;

	/* Alternative index for {@code byLocalPolicy}. */
	public const int byLocalPolicy = 2;

	/* Alternative index for {@code byOther} (carried on the wire under context tag [0]). */
	public const int byOther = 3;

	private const int BY_OTHER_TAG = 0;

	private readonly int type;

	private readonly Asn1Encodable value;

	/*
	 * Create a {@code byUri} discovery method carrying the supplied URI.
	 */
	public static CertDiscoveryMethod ByUri(string uri) {
		return new CertDiscoveryMethod(byUri, new DerIA5String(uri));
	}

	/*
	 * Create a {@code byInclusion} discovery method embedding the supplied
	 * certificate directly.
	 */
	public static CertDiscoveryMethod ByInclusion(X509CertificateStructure certificate) {
		return new CertDiscoveryMethod(byInclusion, certificate);
	}

	/*
	 * Create a {@code byLocalPolicy} discovery method (the wire form is
	 * ASN.1 NULL; the relying party resolves the certificate through local
	 * configuration).
	 */
	public static CertDiscoveryMethod ByLocalPolicy() {
		return new CertDiscoveryMethod(byLocalPolicy, DerNull.Instance);
	}

	/*
	 * Create a {@code byOther} discovery method, an instance of the
	 * OTHER-DISCOVERY-METHOD information object class.
	 *
	 * @param methodType  the type-id identifying the method.
	 * @param methodValue the value associated with that type-id.
	 */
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

	/*
	 * Return one of {@link #byUri}, {@link #byInclusion}, {@link #byLocalPolicy},
	 * {@link #byOther}.
	 */
	public virtual int GetType() {
		return type;
	}

	/*
	 * Return the URI carried by a {@code byUri} method, or {@code null} for
	 * the other alternatives.
	 */
	public virtual string GetUri() {
		return type == byUri ? ((Asn1ia5String)value).GetString() : null;
	}

	/*
	 * Return the certificate carried by a {@code byInclusion} method, or
	 * {@code null} for the other alternatives.
	 */
	public virtual X509CertificateStructure GetCertificate() {
		return type == byInclusion ? (X509CertificateStructure)value : null;
	}

	/*
	 * Return the type-id of a {@code byOther} method, or {@code null} for the
	 * other alternatives.
	 */
	public virtual DerObjectIdentifier GetOtherMethodType() {
		return type == byOther ? ((OtherName)value).TypeID : null;
	}

	/*
	 * Return the value of a {@code byOther} method, or {@code null} for the
	 * other alternatives.
	 */
	public virtual Asn1Encodable GetOtherMethodValue() {
		return type == byOther ? ((OtherName)value).Value : null;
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
