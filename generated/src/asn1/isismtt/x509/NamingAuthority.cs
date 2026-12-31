namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using IAsn1String = Org.BouncyCastle.Asn1.IAsn1String;
using IIsisMttObjectIdentifiers = Org.BouncyCastle.Asn1.IsisMtt.IIsisMttObjectIdentifiers;

/// <summary>
/// Names of authorities which are responsible for the administration of title
/// registers.
/// </summary>
/// <seealso cref="AdmissionSyntax"/>
/// <remarks>
/// <code>
///             NamingAuthority ::= SEQUENCE
///             {
///               namingAuthorityId OBJECT IDENTIFIER OPTIONAL,
///               namingAuthorityUrl IA5String OPTIONAL,
///               namingAuthorityText DirectoryString(SIZE(1..128)) OPTIONAL
///             }
/// </code>
/// </remarks>
public partial class NamingAuthority : Asn1Encodable {
	/// <summary>
	/// Profession OIDs should always be defined under the OID branch of the
	/// responsible naming authority. At the time of this writing, the work group
	/// �Recht, Wirtschaft, Steuern� (�Law, Economy, Taxes�) is registered as the
	/// first naming authority under the OID id-isismtt-at-namingAuthorities.
	/// </summary>
	public static readonly DerObjectIdentifier IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern = new DerObjectIdentifier(IIsisMttObjectIdentifiers.IdIsisMttATNamingAuthorities + ".1");

	private DerObjectIdentifier namingAuthorityId;

	private string namingAuthorityUrl;

	private DirectoryString namingAuthorityText;

	public static NamingAuthority GetInstance(object obj) {
		if (obj == null || obj is NamingAuthority) {
			return (NamingAuthority)obj;
		}
		if (obj is Asn1Sequence) {
			return new NamingAuthority((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	public static NamingAuthority GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	/// <remarks>
	/// <code>
	///             NamingAuthority ::= SEQUENCE
	///             {
	///               namingAuthorityId OBJECT IDENTIFIER OPTIONAL,
	///               namingAuthorityUrl IA5String OPTIONAL,
	///               namingAuthorityText DirectoryString(SIZE(1..128)) OPTIONAL
	///             }
	/// </code>
	/// </remarks>
	private NamingAuthority(Asn1Sequence seq) {
		int count = seq.Count;
		if (count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		// namingAuthorityId, namingAuthorityUrl, namingAuthorityText, each optional, in that order
		int i = 0;
		if (i < count && seq.GetObjectAt(i) is DerObjectIdentifier) {
			namingAuthorityId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(i++));
		}
		if (i < count && seq.GetObjectAt(i) is Asn1ia5String) {
			namingAuthorityUrl = Asn1ia5String.GetInstance(seq.GetObjectAt(i++)).String;
		}
		if (i < count && seq.GetObjectAt(i) is IAsn1String) {
			namingAuthorityText = DirectoryString.GetInstance(seq.GetObjectAt(i++));
		}
		if (i != count) {
			throw new System.ArgumentException("Bad object encountered: " + seq.GetObjectAt(i).GetType());
		}
	}

	/// <summary>Constructor from given details.</summary>
	/// <param name="namingAuthorityId">ObjectIdentifier for naming authority.</param>
	/// <param name="namingAuthorityUrl">URL for naming authority.</param>
	/// <param name="namingAuthorityText">Textual representation of naming authority.</param>
	/// <remarks>All parameters can be combined.</remarks>
	public NamingAuthority(DerObjectIdentifier namingAuthorityId, string namingAuthorityUrl, DirectoryString namingAuthorityText) {
		this.namingAuthorityId = namingAuthorityId;
		this.namingAuthorityUrl = namingAuthorityUrl;
		this.namingAuthorityText = namingAuthorityText;
	}

	/// <returns>Returns the namingAuthorityId.</returns>
	public virtual DerObjectIdentifier NamingAuthorityID {
		get {
			return namingAuthorityId;
		}
	}

	/// <returns>Returns the namingAuthorityText.</returns>
	public virtual DirectoryString NamingAuthorityText {
		get {
			return namingAuthorityText;
		}
	}

	/// <returns>Returns the namingAuthorityUrl.</returns>
	public virtual string NamingAuthorityUrl {
		get {
			return namingAuthorityUrl;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a DERObject</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///             NamingAuthority ::= SEQUENCE
	///             {
	///               namingAuthorityId OBJECT IDENTIFIER OPTIONAL,
	///               namingAuthorityUrl IA5String OPTIONAL,
	///               namingAuthorityText DirectoryString(SIZE(1..128)) OPTIONAL
	///             }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(3);
		if (namingAuthorityId != null) {
			vec.Add(namingAuthorityId);
		}
		if (namingAuthorityUrl != null) {
			vec.Add(new DerIA5String(namingAuthorityUrl, true));
		}
		if (namingAuthorityText != null) {
			vec.Add(namingAuthorityText);
		}
		return new DerSequence(vec);
	}
}
