using System;

using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;

namespace Org.BouncyCastle.Asn1.Smime
{
    partial class SmimeCapability
    {

        /// <summary>Return an <see cref="SmimeCapability"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SmimeCapability"/>.</returns>
        public static SmimeCapability GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new SmimeCapability(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="SmimeCapability"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SmimeCapability"/>.</returns>
        public static SmimeCapability GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new SmimeCapability(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
