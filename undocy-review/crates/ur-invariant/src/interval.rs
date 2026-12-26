//! Lightweight `i128` interval and nullability abstract domains.
//!
//! All operations are total, panic-free, and overflow-safe: arithmetic uses
//! checked `i128` operations and widens to [`Interval::Unknown`] rather than
//! silently clamping or wrapping into unsound bounds.

/// Default upper bound on widening iterations per loop scope.
pub const MAX_WIDENING_ITERS: usize = 3;

/// Contiguous closed integer interval lattice over `i128`.
///
/// Ordering: `Empty` (bottom) ⊑ `Range { lo, hi }` ⊑ `Unknown` (top).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub enum Interval {
    /// Bottom element representing unreachable states or an empty value set.
    Empty,
    /// Closed integer range `[lo, hi]` with invariant `lo <= hi`.
    Range { lo: i128, hi: i128 },
    /// Top element representing all possible integers (or unknown runtime value).
    #[default]
    Unknown,
}

impl Interval {
    /// Constructs a singleton interval `[v, v]`.
    #[must_use]
    pub const fn const_val(v: i128) -> Self {
        Self::Range { lo: v, hi: v }
    }

    /// Constructs a closed interval `[lo, hi]`, collapsing inverted bounds to [`Interval::Empty`].
    #[must_use]
    pub const fn range(lo: i128, hi: i128) -> Self {
        if lo > hi {
            Self::Empty
        } else {
            Self::Range { lo, hi }
        }
    }

    /// Returns the non-negative interval `[0, i128::MAX]`.
    #[must_use]
    pub const fn non_negative() -> Self {
        Self::Range {
            lo: 0,
            hi: i128::MAX,
        }
    }

    /// Returns `true` if this interval is the bottom element ([`Interval::Empty`]).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// Returns `true` if `0` is a member of this interval (`Unknown` includes `0`).
    #[must_use]
    pub const fn contains_zero(&self) -> bool {
        match self {
            Self::Empty => false,
            Self::Range { lo, hi } => *lo <= 0 && 0 <= *hi,
            Self::Unknown => true,
        }
    }

    /// Returns `true` if this interval represents the exact singleton `[0, 0]`.
    #[must_use]
    pub const fn definitely_zero(&self) -> bool {
        matches!(self, Self::Range { lo: 0, hi: 0 })
    }

    /// Computes the least upper bound (convex hull) of two intervals.
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Empty, x) | (x, Self::Empty) => *x,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Range { lo: l1, hi: h1 }, Self::Range { lo: l2, hi: h2 }) => Self::Range {
                lo: (*l1).min(*l2),
                hi: (*h1).max(*h2),
            },
        }
    }

    /// Computes the greatest lower bound (intersection) of two intervals.
    #[must_use]
    pub fn meet(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Empty, _) | (_, Self::Empty) => Self::Empty,
            (Self::Unknown, x) | (x, Self::Unknown) => *x,
            (Self::Range { lo: l1, hi: h1 }, Self::Range { lo: l2, hi: h2 }) => {
                Self::range((*l1).max(*l2), (*h1).min(*h2))
            }
        }
    }

    /// Applies standard Cousot widening `prev ∇ self`, where `self` is the newly
    /// observed interval and `prev` is the prior iteration's interval.
    ///
    /// Moving lower bounds jump to `i128::MIN` and moving upper bounds jump to
    /// `i128::MAX` (collapsing to [`Interval::Unknown`] when both extremes are hit),
    /// ensuring loop fixed-point convergence in at most two widen steps per variable.
    #[must_use]
    pub fn widen(&self, prev: &Self) -> Self {
        match (self, prev) {
            (Self::Empty, p) => *p,
            (n, Self::Empty) => *n,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Range { lo: n_lo, hi: n_hi }, Self::Range { lo: p_lo, hi: p_hi }) => {
                let lo = if *n_lo < *p_lo { i128::MIN } else { *p_lo };
                let hi = if *n_hi > *p_hi { i128::MAX } else { *p_hi };
                if lo == i128::MIN && hi == i128::MAX {
                    Self::Unknown
                } else {
                    Self::Range { lo, hi }
                }
            }
        }
    }

    /// Interval addition using checked `i128` arithmetic (widens to `Unknown` on overflow).
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Empty, _) | (_, Self::Empty) => Self::Empty,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Range { lo: l1, hi: h1 }, Self::Range { lo: l2, hi: h2 }) => {
                match (l1.checked_add(*l2), h1.checked_add(*h2)) {
                    (Some(lo), Some(hi)) => Self::range(lo, hi),
                    _ => Self::Unknown,
                }
            }
        }
    }

    /// Interval subtraction using checked `i128` arithmetic (widens to `Unknown` on overflow).
    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Empty, _) | (_, Self::Empty) => Self::Empty,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Range { lo: l1, hi: h1 }, Self::Range { lo: l2, hi: h2 }) => {
                match (l1.checked_sub(*h2), h1.checked_sub(*l2)) {
                    (Some(lo), Some(hi)) => Self::range(lo, hi),
                    _ => Self::Unknown,
                }
            }
        }
    }

    /// Interval multiplication using checked `i128` corner products (widens to `Unknown` on overflow).
    #[must_use]
    pub fn mul(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Empty, _) | (_, Self::Empty) => Self::Empty,
            (x, y) if x.definitely_zero() || y.definitely_zero() => Self::const_val(0),
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Range { lo: l1, hi: h1 }, Self::Range { lo: l2, hi: h2 }) => {
                let (Some(p1), Some(p2), Some(p3), Some(p4)) = (
                    l1.checked_mul(*l2),
                    l1.checked_mul(*h2),
                    h1.checked_mul(*l2),
                    h1.checked_mul(*h2),
                ) else {
                    return Self::Unknown;
                };
                let lo = p1.min(p2).min(p3).min(p4);
                let hi = p1.max(p2).max(p3).max(p4);
                Self::range(lo, hi)
            }
        }
    }

    /// Interval negation `-self` using checked `i128` arithmetic (widens to `Unknown` on overflow).
    #[must_use]
    pub fn neg(&self) -> Self {
        match self {
            Self::Empty => Self::Empty,
            Self::Unknown => Self::Unknown,
            Self::Range { lo, hi } => match (hi.checked_neg(), lo.checked_neg()) {
                (Some(new_lo), Some(new_hi)) => Self::range(new_lo, new_hi),
                _ => Self::Unknown,
            },
        }
    }

    /// Excludes `0` from the interval when it lies at an endpoint or is the sole member.
    ///
    /// Interior zeros (`lo < 0 < hi`) remain inside the convex hull; callers pair this
    /// with a separate non-zero predicate set to preserve exact `x != 0` branch facts.
    #[must_use]
    pub fn narrow_ne_zero(&self) -> Self {
        match self {
            Self::Empty => Self::Empty,
            Self::Unknown => Self::Unknown,
            Self::Range { lo: 0, hi: 0 } => Self::Empty,
            Self::Range { lo: 0, hi } => Self::Range { lo: 1, hi: *hi },
            Self::Range { lo, hi: 0 } => Self::Range { lo: *lo, hi: -1 },
            Self::Range { lo, hi } => Self::Range { lo: *lo, hi: *hi },
        }
    }

    /// Narrows the interval to values strictly less than `bound`.
    #[must_use]
    pub fn narrow_lt(&self, bound: i128) -> Self {
        let Some(hi_bound) = bound.checked_sub(1) else {
            return Self::Empty;
        };
        self.meet(&Self::Range {
            lo: i128::MIN,
            hi: hi_bound,
        })
    }

    /// Narrows the interval to values less than or equal to `bound`.
    #[must_use]
    pub fn narrow_le(&self, bound: i128) -> Self {
        self.meet(&Self::Range {
            lo: i128::MIN,
            hi: bound,
        })
    }

    /// Narrows the interval to values strictly greater than `bound`.
    #[must_use]
    pub fn narrow_gt(&self, bound: i128) -> Self {
        let Some(lo_bound) = bound.checked_add(1) else {
            return Self::Empty;
        };
        self.meet(&Self::Range {
            lo: lo_bound,
            hi: i128::MAX,
        })
    }

    /// Narrows the interval to values greater than or equal to `bound`.
    #[must_use]
    pub fn narrow_ge(&self, bound: i128) -> Self {
        self.meet(&Self::Range {
            lo: bound,
            hi: i128::MAX,
        })
    }

    /// Narrows the interval to the exact value `val`.
    #[must_use]
    pub fn narrow_eq(&self, val: i128) -> Self {
        self.meet(&Self::const_val(val))
    }
}

/// Abstract nullability state for `Option<T>` (Rust) and `Optional[T]` / `None` (Python).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub enum Nullability {
    /// Proven non-null along all active paths.
    NonNull,
    /// May be null along at least one path (hazard on unguarded dereference).
    MaybeNull,
    /// Definitely null / `None` along all active paths.
    Null,
    /// Untracked or unannotated value.
    #[default]
    Unknown,
}

impl Nullability {
    /// Returns `true` when unguarded dereference may fail (`MaybeNull` or `Null`).
    #[must_use]
    pub const fn is_nullable(self) -> bool {
        matches!(self, Self::MaybeNull | Self::Null)
    }

    /// Computes the associative, commutative, idempotent join across control-flow branches.
    ///
    /// `MaybeNull` dominates every other value; combining `Null` with `NonNull` or
    /// `Unknown` conservatively yields `MaybeNull`; `Unknown` dominates `NonNull`.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::NonNull, Self::NonNull) => Self::NonNull,
            (Self::Null, Self::Null) => Self::Null,
            (Self::Unknown, Self::Unknown) => Self::Unknown,
            (Self::MaybeNull, _)
            | (_, Self::MaybeNull)
            | (Self::Null, Self::NonNull)
            | (Self::NonNull, Self::Null)
            | (Self::Null, Self::Unknown)
            | (Self::Unknown, Self::Null) => Self::MaybeNull,
            (Self::NonNull, Self::Unknown) | (Self::Unknown, Self::NonNull) => Self::Unknown,
        }
    }
}
