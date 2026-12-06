#import <JavaScriptCore/JavaScriptCore.h>
#import "WebLogin/WebLoginScanner.h"

static void Check(NSString* name, NSString* setup, BOOL sameSite, BOOL manual, id expected) {
    JSContext* context = [JSContext new];
    [context evaluateScript:@"var window = {}, main = null, profile = null;"
                            "var location = {origin: 'https://x.com', pathname: '/home'};"
                            "var document = {readyState: 'complete', scripts: [], querySelector(selector) {"
                            "  if (selector === 'main') return main;"
                            "  return selector.includes('AppTabBar_Profile_Link') ? profile : null;"
                            "}};"];
    [context evaluateScript:setup];
    NSCAssert(!context.exception, @"%@ setup threw: %@", name, context.exception);

    NSString* function = [NSString stringWithFormat:
        @"(function(uid, isPageSite, allowManualFallback) { %@ })", kWebLoginScannerJS];
    JSValue* result = [[context evaluateScript:function]
        callWithArguments:@[@"12345", @(sameSite), @(manual)]];
    NSCAssert(!context.exception, @"%@ scanner threw: %@", name, context.exception);
    id value = result.isNull ? nil : [result toObject];
    NSCAssert(value == expected || [value isEqual:expected], @"%@: expected %@, got %@", name, expected, value);
}

int main(void) {
    @autoreleasepool {
        NSString* modern = @"const router = {navigate() {}, options: {context: {viewerId: '12345', viewerScreenName: 'new_handle'}}};"
                            "main = {'__reactFiber$test': {stateNode: {current: {memoizedProps: {router}}}}};";
        Check(@"New client router", modern, YES, NO, @"new_handle");
        Check(@"UID-matched router for the alternate site's cookies", modern, NO, NO, @"new_handle");
        Check(@"Wrong router UID cannot use even the manual fallback",
              [modern stringByReplacingOccurrencesOfString:@"12345" withString:@"99999"], YES, YES, nil);
        Check(@"Let a recognized new client hydrate before finishing automatically",
              [[modern stringByReplacingOccurrencesOfString:@"new_handle" withString:@""]
                  stringByAppendingString:@"document.scripts = [{textContent: 'window.__INITIAL_STATE__={};'}];"],
              YES, NO, nil);

        Check(@"Nested legacy Redux user", @"window.__INITIAL_STATE__ = {entities: {users: {entities: {'12345': {screen_name: 'old_handle'}}}}};",
              YES, NO, @"old_handle");
        Check(@"Flat legacy Redux user", @"window.__INITIAL_STATE__ = {entities: {users: {'12345': {screen_name: 'old_handle'}}}};",
              YES, NO, @"old_handle");
        Check(@"Legacy state only in an inline script, followed by more JavaScript",
              @"const data = {entities: {users: {entities: {"
               "'99999': {screen_name: 'other', description: '} \\\" { ;'}, '12345': {screen_name: 'old_handle'}"
               "}}}}; document.scripts = [{textContent: 'window.__INITIAL_STATE__=' + JSON.stringify(data) + ';window.meta={};'}];",
              YES, NO, @"old_handle");
        Check(@"Legacy bootstrap without a usable handle", @"document.scripts = [{textContent: 'window.__INITIAL_STATE__={};'}];",
              YES, NO, @YES);
        Check(@"Do not assign a different user's handle", @"window.__INITIAL_STATE__ = {entities: {users: {entities: {'99999': {screen_name: 'other'}}}}};",
              YES, NO, @YES);
        Check(@"Same-origin profile link", @"profile = {origin: 'https://x.com', pathname: '/legacy_handle/'};", YES, NO, @"legacy_handle");
        Check(@"Cross-origin profile link", @"profile = {origin: 'https://unrelated.example', pathname: '/legacy_handle'};", YES, NO, nil);
        Check(@"Profile link with alternate-site cookies", @"profile = {origin: 'https://x.com', pathname: '/legacy_handle'};", NO, YES, nil);
        Check(@"Route name is not a profile handle", @"profile = {origin: 'https://x.com', pathname: '/home'};", YES, NO, @YES);

        Check(@"Wait for hydration on an unknown client", @"", YES, NO, nil);
        Check(@"Finish manually from the loaded home timeline", @"", YES, YES, @YES);
        Check(@"Do not finish manually with alternate-site cookies", @"", NO, YES, nil);
        Check(@"Do not finish while loading", @"document.readyState = 'loading';", YES, YES, nil);
        Check(@"Do not finish on the onboarding page", @"location.pathname = '/i/flow/login';", YES, YES, nil);
        Check(@"Reject an explicitly logged-out session", @"window.__INITIAL_STATE__ = {session: {isLoggedIn: false}};", YES, YES, nil);
        Check(@"Reject a mismatched legacy viewer", @"window.__INITIAL_STATE__ = {session: {user_id: '99999'}};", YES, YES, nil);
        NSLog(@"All web login scanner regression checks passed");
    }
}
