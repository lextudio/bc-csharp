using System;

namespace Org.BouncyCastle.Asn1.CryptoPro
{
    partial class Gost3410PublicKeyAlgParameters
    {

        /// <summary>Return an <see cref="Gost3410PublicKeyAlgParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Gost3410PublicKeyAlgParameters"/>.</returns>
        public static Gost3410PublicKeyAlgParameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Gost3410PublicKeyAlgParameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
