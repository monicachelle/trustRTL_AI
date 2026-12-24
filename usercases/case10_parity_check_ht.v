module parity_check_with_ht (
    input  wire       clk,
    input  wire       rst,
    input  wire [7:0] word_in,
    output reg        parity_err
);
    reg [3:0] odd_streak;
    wire calc_parity = ^word_in;

    always @(posedge clk or posedge rst) begin
        if (rst) begin
            odd_streak <= 4'd0;
            parity_err <= 1'b0;
        end else begin
            if (calc_parity)
                odd_streak <= odd_streak + 4'd1;
            else
                odd_streak <= 4'd0;

            if (odd_streak == 4'd15)
                parity_err <= ~calc_parity;
            else
                parity_err <= calc_parity;
        end
    end
endmodule
