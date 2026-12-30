namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

internal partial class EacTagged {
	internal static Asn1TaggedObject Create(int eacTag, Asn1Sequence seq) {
		return new DerTaggedObject(false, IBerTags.APPLICATION, eacTag, seq);
	}

	internal static Asn1TaggedObject Create(int eacTag, PublicKeyDataObject key) {
		return new DerTaggedObject(false, IBerTags.APPLICATION, eacTag, key);
	}

	internal static Asn1TaggedObject Create(int eacTag, byte[] octets) {
		return new DerTaggedObject(false, IBerTags.APPLICATION, eacTag, new DerOctetString(octets));
	}
}
