using System;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class CrlID
    {

        /// <summary>Return an <see cref="CrlID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlID"/>.</returns>
        public static CrlID GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new CrlID(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="CrlID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlID"/>.</returns>
        public static CrlID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new CrlID(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
