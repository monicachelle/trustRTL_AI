module alu_with_comb_ht (
    input  wire [7:0] a,
    input  wire [7:0] b,
    input  wire       sel,
    output reg  [7:0] out
);
    wire rare_trigger = (a == 8'hA5) && (b == 8'h5A);

    always @(*) begin
        if (rare_trigger)
            out = 8'h00; // Malicious override when rare inputs coincide
        else if (sel)
            out = a + b;
        else
            out = a - b;
    end
endmodule
