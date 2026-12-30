using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class DHParameter
    {

        /// <summary>Return an <see cref="DHParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DHParameter"/>.</returns>
        public static DHParameter GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new DHParameter(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="DHParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DHParameter"/>.</returns>
        public static DHParameter GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new DHParameter(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
