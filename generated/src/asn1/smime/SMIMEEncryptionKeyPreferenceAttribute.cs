namespace Org.BouncyCastle.Asn1.Smime;

using Org.BouncyCastle.Sharpen;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using DerSet = Org.BouncyCastle.Asn1.DerSet;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IssuerAndSerialNumber = Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber;
using RecipientKeyIdentifier = Org.BouncyCastle.Asn1.Cms.RecipientKeyIdentifier;

/*
 * The SMIMEEncryptionKeyPreference object.
 * <pre>
 * SMIMEEncryptionKeyPreference ::= CHOICE {
 *     issuerAndSerialNumber   [0] IssuerAndSerialNumber,
 *     receipentKeyId          [1] RecipientKeyIdentifier,
 *     subjectAltKeyIdentifier [2] SubjectKeyIdentifier
 * }
 * </pre>
 */
public partial class SmimeEncryptionKeyPreferenceAttribute : Attribute {
	public SmimeEncryptionKeyPreferenceAttribute(IssuerAndSerialNumber issAndSer) : base(SmimeAttributes.EncrypKeyPref, new DerSet(new DerTaggedObject(false, 0, issAndSer))) {
	}

	public SmimeEncryptionKeyPreferenceAttribute(RecipientKeyIdentifier rKeyId) : base(SmimeAttributes.EncrypKeyPref, new DerSet(new DerTaggedObject(false, 1, rKeyId))) {
	}

	/*
	 * @param sKeyId the subjectKeyIdentifier value (normally the X.509 one)
	 */
	public SmimeEncryptionKeyPreferenceAttribute(Asn1OctetString sKeyId) : base(SmimeAttributes.EncrypKeyPref, new DerSet(new DerTaggedObject(false, 2, sKeyId))) {
	}
}
