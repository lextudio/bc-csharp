namespace Org.BouncyCastle.Asn1.Smime;

using Org.BouncyCastle.Sharpen;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using DerSet = Org.BouncyCastle.Asn1.DerSet;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IssuerAndSerialNumber = Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber;
using RecipientKeyIdentifier = Org.BouncyCastle.Asn1.Cms.RecipientKeyIdentifier;

/// <summary>The SMIMEEncryptionKeyPreference object.</summary>
/// <remarks>
/// <code>
/// SMIMEEncryptionKeyPreference ::= CHOICE {
///     issuerAndSerialNumber   [0] IssuerAndSerialNumber,
///     receipentKeyId          [1] RecipientKeyIdentifier,
///     subjectAltKeyIdentifier [2] SubjectKeyIdentifier
/// }
/// </code>
/// </remarks>
public partial class SmimeEncryptionKeyPreferenceAttribute : Attribute {
	public SmimeEncryptionKeyPreferenceAttribute(IssuerAndSerialNumber issAndSer) : base(ISmimeAttributes.EncrypKeyPref, new DerSet(new DerTaggedObject(false, 0, issAndSer))) {
	}

	public SmimeEncryptionKeyPreferenceAttribute(RecipientKeyIdentifier rKeyId) : base(ISmimeAttributes.EncrypKeyPref, new DerSet(new DerTaggedObject(false, 1, rKeyId))) {
	}

	/// <param name="sKeyId">the subjectKeyIdentifier value (normally the X.509 one)</param>
	public SmimeEncryptionKeyPreferenceAttribute(Asn1OctetString sKeyId) : base(ISmimeAttributes.EncrypKeyPref, new DerSet(new DerTaggedObject(false, 2, sKeyId))) {
	}
}
