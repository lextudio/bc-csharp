using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Oiw
{
    partial class ElGamalParameter
    {

        /// <summary>Return an <see cref="ElGamalParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ElGamalParameter"/>.</returns>
        public static ElGamalParameter GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new ElGamalParameter(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="ElGamalParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ElGamalParameter"/>.</returns>
        public static ElGamalParameter GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new ElGamalParameter(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
