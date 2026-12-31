namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

public abstract partial class PublicKeyDataObject : Asn1Encodable {
	public static PublicKeyDataObject GetInstance(object obj) {
		if (obj is PublicKeyDataObject) {
			return (PublicKeyDataObject)obj;
		}
		if (obj != null) {
			Asn1Sequence seq = Asn1Sequence.GetInstance(obj);
			DerObjectIdentifier usage = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			if (usage.On(IEacObjectIdentifiers.id_TA_ECDSA)) {
				return new ECDsaPublicKey(seq);
			}
			else {
				return new RsaPublicKey(seq);
			}
		}
		return null;
	}

	public abstract DerObjectIdentifier Usage { get; }
}
