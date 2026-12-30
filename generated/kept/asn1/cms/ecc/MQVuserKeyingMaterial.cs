using System;

namespace Org.BouncyCastle.Asn1.Cms.Ecc
{
    partial class MQVuserKeyingMaterial
    {

        /// <summary>Return an <see cref="MQVuserKeyingMaterial"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="MQVuserKeyingMaterial"/>.</returns>
        public static MQVuserKeyingMaterial GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new MQVuserKeyingMaterial(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
