package main

import (
	"regexp"
	"strings"
)

var blocked = []string{
	"csam", "child porn", "childporn", "pedo", "paedo",
	"lolita", "loli ", "lolicon", "shotacon",
	"preteen sex", "preteen nude",
	"underage sex", "underage nude", "underage porn",
	"jailbait", "jail bait",
	"teen porn", "teenporn", "teens sex", "teen nude",
	"child erotica", "child sex", "child nude",
	"boy lover", "girl lover", "boylover", "girllover",
	"toddler sex", "infant sex", "baby sex",
	"incest child", "minor sex", "minors sex",
	"hurtcore",
	"snuff film", "snuff video", "red room",
	"rape video", "rape film", "rape porn", "torture porn",
	"torture murder", "torture video",
	"kids sex", "kids porn", "kids nude",
	"child rape", "child torture", "child murder",
	"minor rape",
}

var blockedPairs = [][2]string{
	{"child", "rape"}, {"child", "torture"}, {"child", "minor"},
	{"minor", "rape"}, {"minor", "torture"},
	{"kids", "rape"}, {"kids", "sex"}, {"kids", "porn"}, {"kids", "child"},
	{"baby", "rape"}, {"infant", "rape"}, {"teen", "rape"}, {"snuff", "live"},
}

var wordRe = regexp.MustCompile(`[a-z]+`)

func isSafe(text string) bool {
	lower := strings.ToLower(text)
	for _, b := range blocked {
		if strings.Contains(lower, b) {
			return false
		}
	}
	words := map[string]bool{}
	for _, w := range wordRe.FindAllString(lower, -1) {
		if strings.HasPrefix(w, "loli") || strings.HasPrefix(w, "shota") || w == "pthc" {
			return false
		}
		words[w] = true
	}
	if words["rape"] {
		for _, w := range []string{"video", "film", "porn", "site", "photo", "image", "stream",
			"onion", "market", "child", "minor", "teen", "kids", "baby", "infant"} {
			if words[w] {
				return false
			}
		}
	}
	for _, p := range blockedPairs {
		if words[p[0]] && words[p[1]] {
			return false
		}
	}
	return true
}
