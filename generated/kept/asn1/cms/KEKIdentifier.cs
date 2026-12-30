using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class KekIdentifier
    {

        /// <summary>Return an <see cref="KekIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KekIdentifier"/>.</returns>
        public static KekIdentifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new KekIdentifier(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}

