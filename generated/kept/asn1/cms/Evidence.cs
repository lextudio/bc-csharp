using System;

using Org.BouncyCastle.Asn1.Tsp;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class Evidence
    {

        /// <summary>Return an <see cref="Evidence"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Evidence"/>.</returns>
        public static Evidence GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);
    }
}
