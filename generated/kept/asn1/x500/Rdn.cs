using System;

namespace Org.BouncyCastle.Asn1.X500
{
    partial class Rdn
    {

        /// <summary>Return an <see cref="Rdn"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Rdn"/>.</returns>
        public static Rdn GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Rdn(Asn1Set.GetTagged(taggedObject, declaredExplicit));
    }
}
