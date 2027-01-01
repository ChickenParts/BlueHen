// Included ahead of every source of a mutation build: bounds checks ask bh_mutant.
#pragma once
extern int bh_mutant;
#define BH_BOUND_OFF(id) (bh_mutant == (id))
