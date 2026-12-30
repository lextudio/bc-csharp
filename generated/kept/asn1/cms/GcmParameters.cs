using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class GcmParameters
    {

        /// <summary>Return an <see cref="GcmParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GcmParameters"/>.</returns>
        public static GcmParameters GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new GcmParameters(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="GcmParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GcmParameters"/>.</returns>
        public static GcmParameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new GcmParameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
