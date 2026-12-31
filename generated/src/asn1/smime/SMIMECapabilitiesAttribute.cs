namespace Org.BouncyCastle.Asn1.Smime;

using Org.BouncyCastle.Sharpen;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerSet = Org.BouncyCastle.Asn1.DerSet;

public partial class SmimeCapabilitiesAttribute : Attribute {
	public SmimeCapabilitiesAttribute(SmimeCapabilityVector capabilities) : base(ISmimeAttributes.SmimeCapabilities, new DerSet(new DerSequence(capabilities.ToAsn1EncodableVector()))) {
	}
}
